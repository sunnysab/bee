use super::*;

/// 配置 Windows UDP 错误语义与主动 PMTU 探测的禁止分片选项。
/// 调用方还须验证 socket 已绑定稳定出口接口，才能启用 PMTU 探测。
#[cfg(target_os = "windows")]
pub(super) fn configure_windows_udp(socket: &std::net::UdpSocket) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        IP_DONTFRAGMENT, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, SIO_UDP_CONNRESET, SO_RCVBUF,
        SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAIoctl, setsockopt,
    };

    let socket_handle = SOCKET(socket.as_raw_socket() as usize);
    // 默认接收队列装不下突发的 Mesh 包。系统拒绝调大时保留原设置。
    let capacity = (2i32 * 1024 * 1024).to_ne_bytes();
    // SAFETY: socket 保持打开，SO_RCVBUF 使用四字节整数。
    let _ = unsafe { setsockopt(socket_handle, SOL_SOCKET, SO_RCVBUF, Some(&capacity)) };
    let disable_reset = 0u32;
    let mut returned = 0u32;
    // SAFETY: socket 保持打开；输入与输出指针指向有效的四字节整数。
    let result = unsafe {
        WSAIoctl(
            socket_handle,
            SIO_UDP_CONNRESET,
            Some(std::ptr::from_ref(&disable_reset).cast()),
            std::mem::size_of_val(&disable_reset) as u32,
            None,
            0,
            &mut returned,
            None,
            None,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: 此处立即读取当前线程的 Winsock 错误。
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError().0
        }));
    }
    let (level, option) = if socket.local_addr()?.is_ipv6() {
        (IPPROTO_IPV6.0, IPV6_DONTFRAG)
    } else {
        (IPPROTO_IP.0, IP_DONTFRAGMENT)
    };
    let enable = 1u32.to_ne_bytes();
    // SAFETY: socket 保持打开，enable 是 Winsock 所要求的四字节 BOOL。
    Ok(unsafe { setsockopt(socket_handle, level, option, Some(&enable)) } != SOCKET_ERROR)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const PMTU_EGRESS_TTL_MS: u64 = 60_000;
const PMTU_PROBE_TIMER_MS: u64 = 16_000;
const PMTU_CONFIRM_TIMER_MS: u64 = 30_000;
const PMTU_VALID_MS: u64 = 120_000;
const PMTU_RAISE_MS: u64 = 600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PmtuPhase {
    Base,
    Searching,
    SearchComplete,
    Error,
    Disabled,
}

impl PmtuPhase {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Searching => "searching",
            Self::SearchComplete => "search_complete",
            Self::Error => "error",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PmtuPurpose {
    Base,
    Search,
    Confirm,
    Recover,
}

#[derive(Clone, Copy)]
pub(super) struct PmtuFlight {
    pub(super) nonce: [u8; 16],
    pub(super) size: u16,
    pub(super) purpose: PmtuPurpose,
    pub(super) deadline: u64,
}

pub(super) struct Dplpmtud {
    pub(super) key: PmtuKey,
    pub(super) phase: PmtuPhase,
    pub(super) confirmed: Option<(u16, u64)>,
    pub(super) high: u16,
    pub(super) hard_high: u16,
    pub(super) failures: u8,
    pub(super) pending: Option<PmtuFlight>,
    pub(super) retry: Option<(u16, PmtuPurpose)>,
    suspended_search: Option<(u8, Option<(u16, PmtuPurpose)>)>,
    pub(super) next_at: u64,
    pub(super) confirm_at: u64,
    pub(super) raise_at: u64,
    pub(super) backoff: u64,
    pub(super) last_event: &'static str,
}

impl Dplpmtud {
    pub(super) fn new(key: PmtuKey, high: u16, now: u64) -> Self {
        Self {
            key,
            phase: PmtuPhase::Base,
            confirmed: None,
            high,
            hard_high: high,
            failures: 0,
            pending: None,
            retry: None,
            suspended_search: None,
            next_at: now,
            confirm_at: u64::MAX,
            raise_at: u64::MAX,
            backoff: PMTU_PROBE_TIMER_MS,
            last_event: "base",
        }
    }

    pub(super) fn intent(&mut self, now: u64, cap: u16) -> Option<(u16, PmtuPurpose)> {
        self.sync_bounds(self.hard_high, cap, now);
        if cap < 1200 {
            return None;
        }
        if let Some(flight) = self.pending {
            if now < flight.deadline {
                return None;
            }
            self.pending = None;
            self.failures = self.failures.saturating_add(1);
            self.last_event = "timeout";
            if self.failures < 3 {
                if self.failures == 2 && flight.purpose == PmtuPurpose::Search {
                    self.high = self.high.min(flight.size.saturating_sub(1));
                    let low = self.confirmed.map_or(1200, |(size, _)| size);
                    let high = self.high.min(cap).max(low);
                    let candidate = if high == low {
                        flight.size
                    } else {
                        low + (high - low).div_ceil(2)
                    };
                    self.retry = Some((candidate, flight.purpose));
                } else {
                    self.retry = Some((flight.size, flight.purpose));
                }
            } else {
                self.failures = 0;
                self.retry = None;
                match flight.purpose {
                    PmtuPurpose::Search => {
                        let low = self.confirmed.map_or(1200, |(size, _)| size);
                        self.high = self.high.min(flight.size.saturating_sub(1)).max(low);
                        self.phase = PmtuPhase::SearchComplete;
                        self.raise_at = now.saturating_add(PMTU_RAISE_MS);
                    }
                    PmtuPurpose::Confirm => {
                        self.confirmed = None;
                        self.suspended_search = None;
                        self.phase = PmtuPhase::Base;
                    }
                    PmtuPurpose::Base => {
                        self.confirmed = None;
                        self.phase = PmtuPhase::Error;
                        self.next_at = now.saturating_add(self.backoff);
                        self.backoff = self.backoff.saturating_mul(2).min(PMTU_RAISE_MS);
                    }
                    PmtuPurpose::Recover => {
                        self.phase = PmtuPhase::Disabled;
                        self.next_at = now.saturating_add(self.backoff);
                        self.backoff = self.backoff.saturating_mul(2).min(PMTU_RAISE_MS);
                    }
                }
            }
        }
        if now < self.next_at {
            return None;
        }
        if self.confirmed.is_some() && now >= self.confirm_at && self.suspended_search.is_none() {
            self.suspended_search = Some((self.failures, self.retry.take()));
            self.failures = 0;
        }
        if let Some(retry) = self.retry {
            return Some(retry);
        }
        if self.suspended_search.is_some() {
            return self.confirmed.map(|(size, _)| (size, PmtuPurpose::Confirm));
        }
        if self.phase == PmtuPhase::Disabled {
            return Some((1200, PmtuPurpose::Recover));
        }
        if self.phase == PmtuPhase::Error {
            return Some((1200, PmtuPurpose::Recover));
        }
        if self.phase == PmtuPhase::Base {
            return Some((1200, PmtuPurpose::Base));
        }
        if now >= self.confirm_at {
            return self.confirmed.map(|(size, _)| (size, PmtuPurpose::Confirm));
        }
        if self.phase == PmtuPhase::SearchComplete {
            if now < self.raise_at {
                return None;
            }
            self.phase = PmtuPhase::Searching;
            self.high = self.hard_high;
        }
        let (low, _) = self.confirmed?;
        let high = self.high.min(cap);
        if low >= high {
            self.phase = PmtuPhase::SearchComplete;
            self.raise_at = now.saturating_add(PMTU_RAISE_MS);
            return None;
        }
        let size = if self.high == self.hard_high {
            high
        } else {
            low + (high - low).div_ceil(2)
        };
        Some((size, PmtuPurpose::Search))
    }

    pub(super) fn sent(&mut self, nonce: [u8; 16], size: u16, purpose: PmtuPurpose, now: u64) {
        self.pending = Some(PmtuFlight {
            nonce,
            size,
            purpose,
            deadline: now.saturating_add(PMTU_PROBE_TIMER_MS),
        });
        self.retry = None;
        self.last_event = "sent";
    }

    /// 复核超时后暂用基础预算，保留原探测流程以便新 ACK 到达时恢复。
    /// 搜索更大帧失败不影响已经确认的较小帧。
    pub(super) fn usable_confirmation(&self, now: u64) -> Option<(u16, u64)> {
        if self.suspended_search.is_some()
            && (self.failures > 0 || self.pending.is_some_and(|flight| now >= flight.deadline))
        {
            return None;
        }
        self.confirmed.filter(|(_, until)| now < *until)
    }

    fn expire_confirmation(&mut self, now: u64) {
        if self.confirmed.is_some_and(|(_, until)| until <= now) {
            self.confirmed = None;
            self.phase = PmtuPhase::Base;
            self.pending = None;
            self.retry = None;
            self.suspended_search = None;
            self.failures = 0;
            self.high = self.hard_high;
            self.last_event = "expired";
        }
    }

    pub(super) fn ack(&mut self, nonce: [u8; 16], size: u16, now: u64) -> bool {
        self.expire_confirmation(now);
        let Some(flight) = self.pending else {
            return false;
        };
        if flight.nonce != nonce || flight.size != size || now >= flight.deadline {
            return false;
        }
        self.pending = None;
        self.failures = 0;
        if flight.purpose == PmtuPurpose::Confirm
            && let Some((failures, retry)) = self.suspended_search.take()
        {
            self.failures = failures;
            self.retry = retry;
        }
        self.confirmed = Some((size, now.saturating_add(PMTU_VALID_MS)));
        self.confirm_at = now.saturating_add(PMTU_CONFIRM_TIMER_MS);
        self.next_at = now.saturating_add(1_000);
        self.backoff = PMTU_PROBE_TIMER_MS;
        self.last_event = "ack";
        if flight.purpose != PmtuPurpose::Confirm {
            self.phase = PmtuPhase::Searching;
        }
        true
    }

    pub(super) fn defer(&mut self, now: u64) {
        if self.confirmed.is_some() && self.usable_confirmation(now).is_none() {
            self.confirmed = None;
            self.phase = PmtuPhase::Base;
            self.high = self.hard_high;
        }
        self.pending = None;
        self.retry = None;
        self.suspended_search = None;
        self.failures = 0;
        self.last_event = "deferred";
    }

    /// 同步真实硬上限与当前 PTB 上限；撤销不再合法的确认和在途工作。
    pub(super) fn sync_bounds(&mut self, hard: u16, cap: u16, now: u64) {
        let cap = cap.min(hard);
        self.expire_confirmation(now);
        let previous_hard = self.hard_high;
        self.hard_high = hard;
        if self.high == previous_hard && self.phase == PmtuPhase::Searching {
            self.high = hard;
        } else {
            self.high = self.high.min(hard);
        }
        if cap < 1200 {
            self.confirmed = None;
            self.pending = None;
            self.retry = None;
            self.suspended_search = None;
            self.failures = 0;
            if !matches!(self.phase, PmtuPhase::Error | PmtuPhase::Disabled) {
                self.phase = PmtuPhase::Error;
                self.next_at = now.saturating_add(self.backoff);
            }
            return;
        }
        if self.confirmed.is_some_and(|(size, _)| size > cap) {
            self.confirmed = None;
            self.pending = None;
            self.retry = None;
            self.suspended_search = None;
            self.failures = 0;
            self.phase = PmtuPhase::Base;
            self.next_at = now;
            return;
        }
        let cancelled = self.pending.is_some_and(|flight| flight.size > cap)
            || self.retry.is_some_and(|(size, _)| size > cap)
            || self
                .suspended_search
                .is_some_and(|(_, retry)| retry.is_some_and(|(size, _)| size > cap));
        if cancelled {
            self.defer(now);
        }
        if let Some((confirmed, _)) = self.confirmed {
            if confirmed == cap {
                if self.phase == PmtuPhase::Searching {
                    self.phase = PmtuPhase::SearchComplete;
                    self.raise_at = now.saturating_add(PMTU_RAISE_MS);
                }
            } else if cancelled {
                self.phase = PmtuPhase::Searching;
                self.retry = Some((cap, PmtuPurpose::Search));
            }
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn lower(&mut self, limit: usize, now: u64) {
        self.sync_bounds(self.hard_high, limit.min(u16::MAX as usize) as u16, now);
        self.last_event = "ptb";
    }
}

pub(super) struct PeeringMtu {
    pub(super) discovery: Dplpmtud,
    pub(super) limit: Option<(u16, u64)>,
}

impl PeeringMtu {
    pub(super) fn cap(&self, now: u64) -> u16 {
        self.limit
            .filter(|(_, until)| now < *until)
            .map_or(self.discovery.hard_high, |(limit, _)| limit)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UdpLink {
    pub unavailable: bool,
    pub frame_limit: Option<u16>,
}

#[derive(Clone, Copy, Default)]
struct LinkState {
    link: UdpLink,
    prefer_after: u64,
}

/// UDP sockets keyed by stable slot. Inactive slots retain their position so removing one
/// listener never renumbers another listener's paths, handshakes or discovery results.
pub(super) struct UdpSockets {
    slots: Vec<Option<runtime::Io<UdpSocket>>>,
}

impl UdpSockets {
    fn new(sockets: Vec<runtime::Io<UdpSocket>>) -> Self {
        Self {
            slots: sockets.into_iter().map(Some).collect(),
        }
    }

    #[allow(dead_code)]
    pub(super) fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[allow(dead_code)]
    pub(super) fn first(&self) -> Option<&runtime::Io<UdpSocket>> {
        self.slots.iter().flatten().next()
    }

    pub(super) fn get(&self, index: usize) -> Option<&runtime::Io<UdpSocket>> {
        self.slots.get(index).and_then(Option::as_ref)
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut runtime::Io<UdpSocket>> {
        self.slots.get_mut(index).and_then(Option::as_mut)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &runtime::Io<UdpSocket>> {
        self.slots.iter().flatten()
    }

    pub(super) fn slots(&self) -> impl Iterator<Item = (usize, &runtime::Io<UdpSocket>)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, socket)| socket.as_ref().map(|socket| (index, socket)))
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn extend<I>(&mut self, sockets: I)
    where
        I: IntoIterator<Item = runtime::Io<UdpSocket>>,
    {
        self.slots.extend(sockets.into_iter().map(Some));
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn pop(&mut self) -> Option<runtime::Io<UdpSocket>> {
        let index = self.slots.iter().rposition(Option::is_some)?;
        let socket = self.slots[index].take();
        self.slots.truncate(index);
        socket
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn insert(&mut self, index: usize, socket: runtime::Io<UdpSocket>) {
        self.slots.insert(index, Some(socket));
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn push(&mut self, socket: runtime::Io<UdpSocket>) {
        self.slots.push(Some(socket));
    }

    /// Install at a stable slot, extending the table with empty positions when needed.
    pub(super) fn place(
        &mut self,
        index: usize,
        socket: runtime::Io<UdpSocket>,
    ) -> Option<runtime::Io<UdpSocket>> {
        if index >= self.slots.len() {
            self.slots.resize_with(index + 1, || None);
        }
        self.slots[index].replace(socket)
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<runtime::Io<UdpSocket>> {
        self.slots.get_mut(index).and_then(Option::take)
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
    }
}

impl std::ops::Index<usize> for UdpSockets {
    type Output = runtime::Io<UdpSocket>;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).expect("active UDP socket slot")
    }
}

impl std::ops::IndexMut<usize> for UdpSockets {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.get_mut(index).expect("active UDP socket slot")
    }
}

impl<'a> IntoIterator for &'a UdpSockets {
    type Item = &'a runtime::Io<UdpSocket>;
    type IntoIter = std::iter::Flatten<std::slice::Iter<'a, Option<runtime::Io<UdpSocket>>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.slots.iter().flatten()
    }
}

impl<'a> IntoIterator for &'a mut UdpSockets {
    type Item = &'a mut runtime::Io<UdpSocket>;
    type IntoIter = std::iter::Flatten<std::slice::IterMut<'a, Option<runtime::Io<UdpSocket>>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.slots.iter_mut().flatten()
    }
}

pub(super) struct NeighborTransports {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) tun_mtu: usize,
    pub(super) neighbors: BTreeMap<NodeId, Neighbor>,
    pub(super) sockets: UdpSockets,
    bound_addrs: Vec<Option<(u64, SocketAddr)>>,
    /// 每个真实 UDP socket 是否已成功启用禁止分片的探测配置。
    pub(super) pmtu_socket_ready: Vec<Option<u64>>,
    udp_links: Vec<LinkState>,
    pub(super) tcp: BTreeMap<(usize, SocketAddr), tcp::Edge>,
    pub(super) tcp_only: bool,
    pub(super) require_hop_auth: bool,
    pub(super) trusted_sockets: BTreeSet<usize>,
    pub(super) pmtu_egress: BTreeMap<(NodeId, Endpoint), PmtuLimit>,
    pub(super) pmtud: BTreeMap<(NodeId, Endpoint), Dplpmtud>,
    pub(super) peering_mtu: BTreeMap<PmtuKey, PeeringMtu>,
    pub(super) pmtu_requests: Bucket,
    pub(super) pmtu_cursor: usize,
    /// Linux 上被内核错误引用的发送；Android 没有错误队列，因此没有这条记录。
    #[cfg(target_os = "linux")]
    pub(super) pmtu_sent: VecDeque<PmtuSent>,
    pub(super) rebindings: Rebindings,
    pub(super) rebind_probes: BTreeMap<TransportPathId, RebindProbe>,
    pub(super) rebind_tuples: BTreeMap<(u32, SocketAddr), TransportPathId>,
    pub(super) rebind_selected: BTreeMap<(NodeId, u32), SocketAddr>,
    pub(super) next_transport: TransportPathId,
}

/// Authorized ingress and tuple facts established by Node before entering the candidate table.
pub(super) struct RebindObservation {
    pub(super) ingress: bee_core::label::CandidateIngress,
    pub(super) peer: NodeId,
    pub(super) socket: u32,
    pub(super) local: SocketAddr,
    pub(super) address: SocketAddr,
    pub(super) received_len: usize,
    pub(super) now: u64,
    pub(super) network: bee_core::NetworkId,
}

impl NeighborTransports {
    pub(super) fn new(
        sockets: Vec<runtime::Io<UdpSocket>>,
        pmtu_socket_ready: Vec<Option<u64>>,
        require_hop_auth: bool,
        rebindings: Rebindings,
    ) -> Self {
        let slot_count = sockets.len();
        let trusted_sockets = if require_hop_auth {
            BTreeSet::new()
        } else {
            (0..slot_count).collect()
        };
        let bound_addrs = sockets
            .iter()
            .map(|s| s.local_addr().ok().map(|addr| (s.generation(), addr)))
            .collect();
        let udp_links = vec![LinkState::default(); slot_count];
        Self {
            tun_mtu: bee_core::packetizer::DEFAULT_INNER_MTU,
            trusted_sockets,
            bound_addrs,
            udp_links,
            sockets: UdpSockets::new(sockets),
            pmtu_socket_ready,
            tcp: BTreeMap::new(),
            tcp_only: false,
            require_hop_auth,
            neighbors: BTreeMap::new(),
            pmtu_egress: BTreeMap::new(),
            pmtud: BTreeMap::new(),
            peering_mtu: BTreeMap::new(),
            pmtu_requests: Bucket::new(8, 8),
            pmtu_cursor: 0,
            #[cfg(target_os = "linux")]
            pmtu_sent: VecDeque::new(),
            rebindings,
            rebind_probes: BTreeMap::new(),
            rebind_tuples: BTreeMap::new(),
            rebind_selected: BTreeMap::new(),
            next_transport: 1,
        }
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn replace_socket(
        &mut self,
        index: usize,
        socket: runtime::Io<UdpSocket>,
        local: SocketAddr,
        ready: Option<u64>,
    ) -> runtime::Io<UdpSocket> {
        self.install_socket(index, socket, local, ready)
            .expect("replacing an active UDP socket")
    }

    /// Install a UDP socket at a stable slot. An empty slot has no placeholder socket,
    /// so metadata is aligned with the slot table and an old generation is returned to
    /// its owner for retirement.
    pub(super) fn install_socket(
        &mut self,
        index: usize,
        socket: runtime::Io<UdpSocket>,
        local: SocketAddr,
        ready: Option<u64>,
    ) -> Option<runtime::Io<UdpSocket>> {
        let needed = index + 1;
        if self.bound_addrs.len() < needed {
            self.bound_addrs.resize(needed, None);
        }
        if self.pmtu_socket_ready.len() < needed {
            self.pmtu_socket_ready.resize(needed, None);
        }
        if self.udp_links.len() < needed {
            self.udp_links.resize(needed, LinkState::default());
        }
        if self.bound_addrs.len() != self.pmtu_socket_ready.len()
            || self.bound_addrs.len() != self.udp_links.len()
        {
            self.bound_addrs.resize(needed, None);
            self.pmtu_socket_ready.resize(needed, None);
            self.udp_links.resize(needed, LinkState::default());
        }
        let old = self.sockets.place(index, socket);
        let current = self.sockets.get(index).expect("socket installed");
        self.bound_addrs[index] = Some((current.generation(), local));
        self.pmtu_socket_ready[index] = ready;
        self.udp_links[index] = LinkState::default();
        if !self.require_hop_auth {
            self.trusted_sockets.insert(index);
        }
        old
    }

    /// Stop owning a listener without moving any other slot.
    pub(super) fn remove_socket(&mut self, index: usize) -> Option<runtime::Io<UdpSocket>> {
        let old = self.sockets.remove(index)?;
        if let Some(bound) = self.bound_addrs.get_mut(index) {
            *bound = None;
        }
        if let Some(ready) = self.pmtu_socket_ready.get_mut(index) {
            *ready = None;
        }
        if let Some(link) = self.udp_links.get_mut(index) {
            *link = LinkState {
                link: UdpLink {
                    unavailable: true,
                    frame_limit: None,
                },
                prefer_after: 0,
            };
        }
        self.trusted_sockets.remove(&index);
        Some(old)
    }

    // Mesh UDP 只用 send_to/recv_from，绑定地址在同一描述符上保持不变。
    // 更换 socket 后读取新地址；permit 对内核绑定的实时复核仍由 native 单独执行。
    pub(super) fn udp_local(&self, index: usize) -> Result<SocketAddr> {
        let socket = self.sockets.get(index).ok_or(Error::Invalid("NO_SOCKET"))?;
        match self.bound_addrs.get(index) {
            Some(Some((generation, addr))) if *generation == socket.generation() => Ok(*addr),
            _ => Ok(socket.local_addr()?),
        }
    }

    pub(super) fn link_limit(&self, socket: usize) -> u16 {
        self.udp_links
            .get(socket)
            .and_then(|state| state.link.frame_limit)
            .unwrap_or(bee_wire::DATA_FRAME_MAX as u16)
    }

    pub(super) fn udp_available(&self, socket: usize) -> bool {
        self.sockets.get(socket).is_some_and(|_| {
            !self
                .udp_links
                .get(socket)
                .is_some_and(|state| state.link.unavailable)
        })
    }
    pub(super) fn udp_recovering(&self, socket: usize, now: u64) -> bool {
        self.udp_links
            .get(socket)
            .is_some_and(|state| now < state.prefer_after)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn refresh_udp_links(
        &mut self,
        interfaces: &crate::bind::Interfaces,
        binds: &[SocketAddr],
        names: &[Option<String>],
        now: u64,
    ) -> bool {
        let mut changed = false;
        for ((socket, _), (&bind, name)) in self.sockets.slots().zip(binds.iter().zip(names)) {
            let state = &mut self.udp_links[socket];
            let link = crate::bind::udp_link(interfaces, bind, name.as_deref());
            if state.link != link {
                if state.link.unavailable != link.unavailable {
                    changed = true;
                    // 只推迟重新优选，不影响探测或唯一可用出口。MTU 更新不重置观察期。
                    state.prefer_after = if link.unavailable {
                        0
                    } else {
                        now.saturating_add(2_000)
                    };
                }
                state.link = link;
                self.pmtud
                    .retain(|(_, endpoint), _| endpoint.socket != socket);
                self.peering_mtu
                    .retain(|key, _| key.endpoint.socket != socket);
            }
        }
        changed
    }

    #[cfg(target_os = "linux")]
    pub(super) fn reset_path_mtu(&mut self, now: u64) {
        self.pmtud.clear();
        self.pmtu_sent.clear();
        for (&key, path) in &mut self.peering_mtu {
            path.discovery = Dplpmtud::new(key, path.discovery.hard_high, now);
        }
    }

    pub(super) fn pmtu_platform_ready(&self, socket: usize) -> bool {
        self.sockets.get(socket).is_some_and(|current| {
            self.pmtu_socket_ready.get(socket).copied().flatten() == Some(current.generation())
        })
    }

    // Callers must first validate the identity and tuple; this only reserves a bounded placeholder.
    pub(super) fn reserve_discovery_tuple(
        &mut self,
        peer: NodeId,
        address: SocketAddr,
        limits: &Limits,
    ) -> Result<(bool, bool)> {
        if self.tuple_owner(address).is_some_and(|owner| owner != peer) {
            return Err(Error::Discovery(bee_core::DiscoveryError::CrossPeer));
        }
        let created = !self.neighbors.contains_key(&peer);
        if created {
            if self.neighbors.len() >= limits.neighbors {
                return Err(Error::Transport(bee_core::TransportError::NeighborLimited));
            }
            self.neighbors.insert(
                peer,
                Neighbor {
                    confirmed_udp: [false; 2],
                    mtus: BTreeMap::new(),
                    configured: BTreeSet::new(),
                    validated: BTreeMap::new(),
                    endpoints: BTreeSet::new(),
                    dynamic: true,
                    probes: BTreeMap::new(),

                    output: Bucket::new(PEER_CONTROL_OUTPUT_BYTES, PEER_CONTROL_OUTPUT_BYTES),
                    signatures: Bucket::new(limits.neighbor.burst, limits.neighbor.per_second),
                },
            );
        }
        let neighbor = self.neighbors.get_mut(&peer).expect("reserved neighbor");
        let known = neighbor.endpoints.contains(&address);
        if !known && neighbor.endpoints.len() >= REBIND_MAX_ENDPOINTS {
            return Err(Error::Transport(
                bee_core::TransportError::RebindEndpointCapacity,
            ));
        }
        if !known {
            neighbor.endpoints.insert(address);
        }
        Ok((created, known))
    }

    pub(super) fn insert_neighbor(
        &mut self,
        id: NodeId,
        addresses: Vec<SocketAddr>,
        limits: &Limits,
    ) {
        self.neighbors.insert(
            id,
            Neighbor {
                confirmed_udp: [false; 2],
                mtus: BTreeMap::new(),
                configured: addresses.iter().copied().collect(),
                endpoints: addresses.into_iter().collect(),
                validated: BTreeMap::new(),
                dynamic: false,
                probes: BTreeMap::new(),
                output: Bucket::new(PEER_CONTROL_OUTPUT_BYTES, PEER_CONTROL_OUTPUT_BYTES),
                signatures: Bucket::new(limits.neighbor.burst, limits.neighbor.per_second),
            },
        );
    }

    pub(super) fn live(&self, now: u64, rank: impl Fn(Endpoint) -> u8) -> BTreeSet<NodeId> {
        self.neighbors
            .keys()
            .copied()
            .filter(|peer| self.ready_endpoint(*peer, now, None, &rank).is_ok())
            .collect()
    }
    pub(super) fn links(
        &self,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> BTreeMap<NodeId, IngressMode> {
        self.live(now, rank)
            .into_iter()
            .filter_map(|peer| {
                if self.require_hop_auth {
                    epochs
                        .get(&peer)
                        .copied()
                        .map(|epoch| (peer, IngressMode::HopAuth { epoch }))
                } else {
                    Some((peer, IngressMode::TrustedLab))
                }
            })
            .collect()
    }
    pub(super) fn ready_transports(
        &self,
        peer: NodeId,
        now: u64,
    ) -> impl Iterator<Item = (Endpoint, u64)> + '_ {
        self.tcp
            .iter()
            .filter_map(move |(&(socket, address), edge)| {
                (edge.peer == peer && edge.ready && edge.until > now).then_some((
                    Endpoint {
                        socket,
                        address,
                        tcp: true,
                    },
                    edge.until,
                ))
            })
            .chain(
                self.neighbors
                    .get(&peer)
                    .into_iter()
                    .flat_map(move |neighbor| {
                        neighbor
                            .validated
                            .iter()
                            .filter_map(move |(&(socket, address), &until)| {
                                (!self.tcp_only && until > now && self.udp_available(socket))
                                    .then_some((
                                        Endpoint {
                                            socket,
                                            address,
                                            tcp: false,
                                        },
                                        until,
                                    ))
                            })
                    }),
            )
    }

    pub(super) fn ready_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        self.select_ready_endpoint(peer, now, ipv6, |_| true, rank)
            .ok_or(Error::Path(bee_core::PathError::NoValidatedPath))
    }

    fn select_ready_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
        allowed: impl Fn(Endpoint) -> bool,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Option<Endpoint> {
        self.ready_transports(peer, now)
            .filter(|(endpoint, _)| {
                ipv6.is_none_or(|v| endpoint.address.is_ipv6() == v) && allowed(*endpoint)
            })
            .min_by_key(|(endpoint, _)| {
                let rebound = !endpoint.tcp
                    && self.rebind_selected.get(&(peer, endpoint.socket as u32))
                        == Some(&endpoint.address);
                (
                    rank(*endpoint),
                    !rebound,
                    !endpoint.tcp,
                    endpoint.address,
                    endpoint.socket,
                )
            })
            .map(|(endpoint, _)| endpoint)
    }

    pub(super) fn ready_data_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        self.ready_data_endpoint_matching(peer, now, ipv6, None, epochs, rank)
    }

    pub(super) fn ready_data_endpoint_for_kind(
        &self,
        peer: NodeId,
        now: u64,
        kind: TransportKind,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        self.ready_data_endpoint_matching(peer, now, None, Some(kind), epochs, rank)
    }

    fn ready_data_endpoint_matching(
        &self,
        peer: NodeId,
        now: u64,
        ipv6: Option<bool>,
        kind: Option<TransportKind>,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        let usable = |endpoint: Endpoint| {
            kind.is_none_or(|kind| endpoint.kind() == kind)
                && self
                    .observed_udp_limit(peer, endpoint, now, epochs)
                    .is_none_or(|limit| limit >= DATA_FRAME_MIN)
                && !self.pmtud.get(&(peer, endpoint)).is_some_and(|state| {
                    self.udp_pmtu_key(peer, endpoint, now, epochs) == Some(state.key)
                        && matches!(state.phase, PmtuPhase::Error | PmtuPhase::Disabled)
                })
        };
        let preferred = self
            .select_ready_endpoint(peer, now, ipv6, usable, &rank)
            .ok_or_else(|| {
                if self
                    .select_ready_endpoint(
                        peer,
                        now,
                        ipv6,
                        |endpoint| kind.is_none_or(|kind| endpoint.kind() == kind),
                        &rank,
                    )
                    .is_none()
                {
                    Error::Path(bee_core::PathError::NoValidatedPath)
                } else {
                    Error::Transport(bee_core::TransportError::MtuTooSmall)
                }
            })?;
        if !preferred.tcp
            && self.rebind_selected.get(&(peer, preferred.socket as u32))
                != Some(&preferred.address)
            && bee_core::transport::is_shared_address_space(preferred.address.ip())
            && let Some(public) = self.select_ready_endpoint(
                peer,
                now,
                ipv6,
                |endpoint| {
                    !endpoint.tcp
                        && rank(endpoint) == rank(preferred)
                        && matches!(endpoint.address, SocketAddr::V4(address) if bee_core::native::public_dht_target(address))
                        && usable(endpoint)
                },
                &rank,
            )
        {
            return Ok(public);
        }
        Ok(preferred)
    }

    pub(super) fn ready_control_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        match self.ready_data_endpoint(peer, now, None, epochs, &rank) {
            // Keep small controls, including recovery and teardown, possible on the last tuple.
            Err(Error::Transport(bee_core::TransportError::MtuTooSmall)) => {
                self.ready_endpoint(peer, now, None, rank)
            }
            endpoint => endpoint,
        }
    }

    pub(super) fn ready_forward_endpoint(
        &self,
        peer: NodeId,
        now: u64,
        len: usize,
        ipv6: Option<bool>,
        epochs: &BTreeMap<NodeId, EpochId>,
        rank: impl Fn(Endpoint) -> u8,
    ) -> Result<Endpoint> {
        let preferred = self.ready_data_endpoint(peer, now, ipv6, epochs, &rank)?;
        if self
            .outbound_budget(peer, preferred, now, epochs)
            .is_ok_and(|limit| limit >= len)
        {
            return Ok(preferred);
        }
        self.select_ready_endpoint(
            peer,
            now,
            ipv6,
            |endpoint| {
                endpoint != preferred
                    && self
                        .outbound_budget(peer, endpoint, now, epochs)
                        .is_ok_and(|limit| limit >= len)
            },
            rank,
        )
        .ok_or(Error::Transport(bee_core::TransportError::PathMtuExceeded))
    }

    pub(super) fn validated_until(&self, peer: NodeId, endpoint: Endpoint) -> Option<u64> {
        let key = (endpoint.socket, endpoint.address);
        if endpoint.tcp {
            self.tcp
                .get(&key)
                .filter(|edge| edge.peer == peer)
                .map(|edge| edge.until)
        } else {
            self.neighbors.get(&peer)?.validated.get(&key).copied()
        }
    }
    pub(super) fn udp_socket_for(&self, address: SocketAddr) -> Option<usize> {
        self.sockets.slots().find_map(|(socket, _)| {
            (self.udp_available(socket)
                && self
                    .udp_local(socket)
                    .is_ok_and(|local| local.is_ipv6() == address.is_ipv6()))
            .then_some(socket)
        })
    }

    pub(super) fn udp_endpoint(&self, next: NodeId, address: SocketAddr) -> Result<Endpoint> {
        let known = self.neighbors.get(&next).and_then(|n| {
            n.validated
                .iter()
                .filter(|((socket, remote), _)| *remote == address && self.udp_available(*socket))
                .max_by_key(|(_, until)| *until)
                .map(|((socket, _), _)| *socket)
        });
        let socket = known
            .or_else(|| self.udp_socket_for(address))
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        Ok(Endpoint {
            address,
            socket,
            tcp: false,
        })
    }
    pub(super) fn validate_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        until: u64,
    ) -> Result<()> {
        if endpoint.tcp {
            let edge = self
                .tcp
                .get_mut(&(endpoint.socket, endpoint.address))
                .filter(|edge| edge.peer == peer)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            edge.until = edge.until.max(until);
            return Ok(());
        }
        let n = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        if !n.endpoints.contains(&endpoint.address) {
            return Err(Error::Path(bee_core::PathError::UnknownEndpoint));
        }
        if n.validated.len() >= 4
            && !n
                .validated
                .contains_key(&(endpoint.socket, endpoint.address))
        {
            return Err(Error::Transport(bee_core::TransportError::EndpointLimited));
        }
        n.validated
            .insert((endpoint.socket, endpoint.address), until);
        Ok(())
    }

    /// The single Neighbor an address belongs to, if any. Candidate addresses are admitted into
    /// the same bounded table, so an already claimed tuple is never re-owned.
    pub(super) fn tuple_owner(&self, address: SocketAddr) -> Option<NodeId> {
        self.neighbors
            .iter()
            .find(|(_, neighbor)| neighbor.endpoints.contains(&address))
            .map(|(id, _)| *id)
    }

    /// A Neighbor with neither a configured nor a validated tuple is only the placeholder of a
    /// discovered attempt: no operator transport and no verified one exists to be rebound.
    pub(super) fn discovery_placeholder(&self, peer: NodeId) -> bool {
        self.neighbors
            .get(&peer)
            .is_some_and(|neighbor| neighbor.configured.is_empty() && neighbor.validated.is_empty())
    }

    /// Pure capacity precheck for one probe destination, so a full table rejects before any
    /// candidate or placeholder is created.
    pub(super) fn endpoint_capacity(&self, peer: NodeId, address: SocketAddr) -> bool {
        self.neighbors.get(&peer).is_some_and(|neighbor| {
            neighbor.endpoints.contains(&address) || neighbor.endpoints.len() < REBIND_MAX_ENDPOINTS
        })
    }

    /// Temporarily admits one probe destination. Bounded per peer and pruned by `rebind_gc`:
    /// only configured addresses, live selections and pending candidates may stay.
    pub(super) fn rebind_endpoint(&mut self, peer: NodeId, address: SocketAddr) -> Result<()> {
        let neighbor = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        if neighbor.endpoints.contains(&address) {
            return Ok(());
        }
        if neighbor.endpoints.len() >= REBIND_MAX_ENDPOINTS {
            return Err(Error::Transport(
                bee_core::TransportError::RebindEndpointCapacity,
            ));
        }
        neighbor.endpoints.insert(address);
        Ok(())
    }

    #[cfg(any(test, feature = "test-harness"))]
    pub(super) fn set_transport_mtu(
        &mut self,
        peer: NodeId,
        socket: usize,
        remote: SocketAddr,
        mtu: usize,
    ) -> Result<()> {
        let local = self
            .sockets
            .get(socket)
            .ok_or(Error::Invalid("NO_SOCKET"))?
            .local_addr()?;
        let kind = if local.is_ipv6() {
            TransportKind::Udp6
        } else {
            TransportKind::Udp4
        };
        bee_core::packetizer::frame_budget(Some(mtu), local, remote, kind)?;
        let neighbor = self
            .neighbors
            .get_mut(&peer)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        if !neighbor.configured.contains(&remote) {
            return Err(Error::Invalid("UNCONFIGURED_ENDPOINT"));
        }
        let endpoint = Endpoint {
            socket,
            address: remote,
            tcp: false,
        };
        if !neighbor.mtus.contains_key(&endpoint) && neighbor.mtus.len() >= 4 {
            return Err(Error::Transport(bee_core::TransportError::MtuStateLimited));
        }
        neighbor.mtus.insert(endpoint, mtu);
        Ok(())
    }

    pub(super) fn control_carrier_limit(&self, endpoint: Endpoint) -> usize {
        if endpoint.tcp {
            bee_wire::envelope::STREAM_MAX
        } else {
            UDP_MAX
        }
    }

    pub(super) fn egress_budget(&self, peer: NodeId, endpoint: Endpoint) -> Result<usize> {
        let neighbor = self
            .neighbors
            .get(&peer)
            .ok_or(Error::Path(bee_core::PathError::NoNeighbor))?;
        let local = self.udp_local(endpoint.socket)?;
        if local.is_ipv6() != endpoint.address.is_ipv6() {
            return Err(Error::Path(bee_core::PathError::SocketFamilyMismatch));
        }
        if endpoint.tcp {
            let edge = self
                .tcp
                .get(&(endpoint.socket, endpoint.address))
                .filter(|edge| edge.peer == peer)
                .ok_or(Error::Invalid("TCP_PEER_MISMATCH"))?;
            let local = edge.carrier.local_addr()?;
            let remote = edge.carrier.peer_addr()?;
            let kind = if local.is_ipv6() {
                TransportKind::Tcp6
            } else {
                TransportKind::Tcp4
            };
            bee_core::packetizer::frame_budget(None, local, remote, kind)
        } else {
            let kind = if local.is_ipv6() {
                TransportKind::Udp6
            } else {
                TransportKind::Udp4
            };
            bee_core::packetizer::frame_budget(
                neighbor.mtus.get(&endpoint).copied(),
                local,
                endpoint.address,
                kind,
            )
        }
    }

    pub(super) fn udp_pmtu_key(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) -> Option<PmtuKey> {
        if endpoint.tcp || self.tcp_only || self.validated_until(peer, endpoint)? <= now {
            return None;
        }
        Some(PmtuKey {
            peer,
            endpoint,
            socket_generation: self.sockets.get(endpoint.socket)?.generation(),
            hop_epoch: *epochs.get(&peer)?,
        })
    }

    pub(super) fn observed_udp_limit(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) -> Option<usize> {
        let observation = self.pmtu_egress.get(&(peer, endpoint))?;
        (observation.valid_until > now
            && self.udp_pmtu_key(peer, endpoint, now, epochs) == Some(observation.key))
        .then_some(observation.limit)
    }

    pub(super) fn outbound_budget(
        &self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) -> Result<usize> {
        let base = self.egress_budget(peer, endpoint)?;
        let state = self
            .pmtud
            .get(&(peer, endpoint))
            .filter(|state| self.udp_pmtu_key(peer, endpoint, now, epochs) == Some(state.key));
        if state.is_some_and(|state| matches!(state.phase, PmtuPhase::Error | PmtuPhase::Disabled))
        {
            return Err(Error::Transport(bee_core::TransportError::MtuTooSmall));
        }
        let base =
            if let Some((confirmed, _)) = state.and_then(|state| state.usable_confirmation(now)) {
                let declared = self.neighbors[&peer].mtus.contains_key(&endpoint);
                usize::from(confirmed).min(if declared {
                    base
                } else {
                    bee_wire::DATA_FRAME_MAX
                })
            } else if endpoint.tcp {
                base
            } else {
                base.min(DATA_FRAME_MIN)
            };
        let base = if endpoint.tcp {
            base
        } else {
            let limit = usize::from(self.link_limit(endpoint.socket));
            if limit < DATA_FRAME_MIN {
                return Err(Error::Transport(bee_core::TransportError::MtuTooSmall));
            }
            base.min(limit)
        };
        match self.observed_udp_limit(peer, endpoint, now, epochs) {
            Some(limit) if limit < DATA_FRAME_MIN => {
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
            }
            Some(limit) => Ok(base.min(limit)),
            None => Ok(base),
        }
    }

    pub(super) fn next_hop_budget(
        &self,
        peer: NodeId,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) -> Result<usize> {
        let mut budget = None;
        let mut too_small = false;
        for (endpoint, _) in self.ready_transports(peer, now) {
            match self.outbound_budget(peer, endpoint, now, epochs) {
                Ok(value) => {
                    budget = Some(budget.map_or(value, |minimum: usize| minimum.min(value)))
                }
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall)) => too_small = true,
                Err(error) => return Err(error),
            }
        }
        budget.ok_or(if too_small {
            Error::Transport(bee_core::TransportError::MtuTooSmall)
        } else {
            Error::Path(bee_core::PathError::NoNeighbor)
        })
    }

    /// Records one send the kernel error queue may later quote.
    ///
    /// 只有 `IP_RECVERR` 会回传引用报文；Android 没有错误队列，就没有值得记录的引用。
    #[cfg(target_os = "linux")]
    pub(super) fn remember_udp_send(&mut self, key: PmtuKey, bytes: &[u8], now: u64) {
        let Some(quote) = bytes.first_chunk::<{ native::PMTU_QUOTE_LEN }>() else {
            return;
        };
        if self.pmtu_sent.len() == PMTU_SENT_LIMIT {
            self.pmtu_sent.pop_front();
        }
        self.pmtu_sent.push_back(PmtuSent {
            key,
            sent_at: now,
            len: bytes.len(),
            quote: *quote,
        });
    }

    pub(super) fn forget_udp_pmtu(&mut self, matches: impl Fn(PmtuKey) -> bool) {
        self.pmtu_egress.retain(|_, value| !matches(value.key));
        self.pmtud.retain(|_, state| !matches(state.key));
        #[cfg(target_os = "linux")]
        self.pmtu_sent.retain(|sent| !matches(sent.key));
    }

    pub(super) fn refresh_validated_transport(
        &mut self,
        peer: NodeId,
        endpoint: Endpoint,
        now: u64,
    ) -> Result<()> {
        if !endpoint.tcp
            && self
                .validated_until(peer, endpoint)
                .is_none_or(|until| until <= now)
        {
            self.forget_udp_pmtu(|key| key.peer == peer && key.endpoint == endpoint);
        }
        self.validate_transport(peer, endpoint, now.saturating_add(60_000))
    }

    pub(super) fn expire_udp_pmtu(&mut self, now: u64, epochs: &BTreeMap<NodeId, EpochId>) {
        let neighbors = &self.neighbors;
        let sockets = &self.sockets;
        self.pmtu_egress.retain(|_, value| {
            let key = value.key;
            value.valid_until > now
                && sockets
                    .get(key.endpoint.socket)
                    .is_some_and(|socket| socket.generation() == key.socket_generation)
                && epochs.get(&key.peer) == Some(&key.hop_epoch)
                && neighbors
                    .get(&key.peer)
                    .and_then(|n| {
                        n.validated
                            .get(&(key.endpoint.socket, key.endpoint.address))
                    })
                    .is_some_and(|until| *until > now)
        });
        self.pmtud.retain(|_, state| {
            let key = state.key;
            sockets
                .get(key.endpoint.socket)
                .is_some_and(|socket| socket.generation() == key.socket_generation)
                && epochs.get(&key.peer) == Some(&key.hop_epoch)
                && neighbors
                    .get(&key.peer)
                    .and_then(|n| {
                        n.validated
                            .get(&(key.endpoint.socket, key.endpoint.address))
                    })
                    .is_some_and(|until| *until > now)
        });
        // 引用记录只在 Linux 上存在，TTL 也只属于它。
        #[cfg(target_os = "linux")]
        while self
            .pmtu_sent
            .front()
            .is_some_and(|sent| now.saturating_sub(sent.sent_at) >= PMTU_QUOTE_TTL_MS)
        {
            self.pmtu_sent.pop_front();
        }
    }

    /// Lowers the observed PMTU of one live validated pair.
    ///
    /// 观测只有两个来源：`IP_RECVERR` 的错误队列与测试显式注入。两者都只存在于 Linux，
    /// 因此这个入口也只在那里存在；Android 没有内核给出的 PMTU 证据可采纳。
    #[cfg(target_os = "linux")]
    pub(super) fn lower_udp_pmtu(
        &mut self,
        key: PmtuKey,
        limit: usize,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) {
        if let Some(path) = self.peering_mtu.get_mut(&key) {
            let cap = usize::from(path.cap(now)).min(limit);
            path.limit = Some((cap as u16, now.saturating_add(PMTU_EGRESS_TTL_MS)));
            path.discovery.lower(cap, now);
            return;
        }
        if self.udp_pmtu_key(key.peer, key.endpoint, now, epochs) != Some(key) {
            return;
        }
        let limit = self
            .observed_udp_limit(key.peer, key.endpoint, now, epochs)
            .map_or(limit, |current| current.min(limit));
        // One live observation per already bounded validated pair. Expire obsolete entries before
        // introducing a new one; never evict a live limit to accept an unrelated measurement.
        if !self.pmtu_egress.contains_key(&(key.peer, key.endpoint)) {
            self.expire_udp_pmtu(now, epochs);
        }
        if let Some(state) = self
            .pmtud
            .get_mut(&(key.peer, key.endpoint))
            .filter(|state| state.key == key)
        {
            state.lower(limit, now);
        }
        self.pmtu_egress.insert(
            (key.peer, key.endpoint),
            PmtuLimit {
                key,
                limit,
                valid_until: now.saturating_add(PMTU_EGRESS_TTL_MS),
            },
        );
    }

    /// Applies one dequeued kernel error to the observed PMTU.
    ///
    /// 两个来源都属于 Linux 的 `IP_RECVERR` 语义：同步的本地路由检查（`SO_EE_ORIGIN_LOCAL`）
    /// 与 ICMP/ICMPv6 报文过大引用。Android 没有这条队列，也就没有可应用的证据。
    #[cfg(target_os = "linux")]
    pub(super) fn apply_udp_error(
        &mut self,
        socket: usize,
        error: native::MeshUdpError,
        failed: Option<(PmtuKey, usize)>,
        now: u64,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) {
        match error {
            native::MeshUdpError::LocalMtu { remote, mtu } => {
                if let Some((key, len)) = failed
                    && key.endpoint.socket == socket
                    && (key.endpoint.address == remote
                        // Linux can report its synchronous IPv4 route check before filling in
                        // UDP ports. The failing send's actual tuple supplies the missing port;
                        // ICMP, in contrast, never gets this exception.
                        || (remote.port() == 0 && remote.ip().to_canonical().is_ipv4()
                            && key.endpoint.address.ip() == remote.ip()))
                {
                    let limit = if mtu == 0 {
                        DATA_FRAME_MIN.min(len.saturating_sub(1))
                    } else {
                        bee_core::packetizer::udp_payload_limit(
                            mtu,
                            remote.ip().to_canonical().is_ipv6(),
                        )
                    };
                    if limit < len {
                        self.lower_udp_pmtu(key, limit, now, epochs);
                    }
                }
            }
            native::MeshUdpError::PacketTooBig { remote, mtu, quote } => {
                let limit = bee_core::packetizer::udp_payload_limit(
                    mtu,
                    remote.ip().to_canonical().is_ipv6(),
                );
                let Some(position) = self.pmtu_sent.iter().rposition(|sent| {
                    sent.key.endpoint.socket == socket
                        && sent.key.endpoint.address == remote
                        && sent.quote == quote
                        && limit < sent.len
                        && sent.sent_at <= now
                        && now - sent.sent_at < PMTU_QUOTE_TTL_MS
                        && (self.peering_mtu.contains_key(&sent.key)
                            || self.udp_pmtu_key(sent.key.peer, sent.key.endpoint, now, epochs)
                                == Some(sent.key))
                }) else {
                    return;
                };
                let sent = self.pmtu_sent.remove(position).expect("matched datagram");
                self.lower_udp_pmtu(sent.key, limit, now, epochs);
            }
            native::MeshUdpError::Other => {}
        }
    }

    /// Dequeues up to one poll's worth of kernel errors for this socket.
    ///
    /// 只有 Linux 有 `MSG_ERRQUEUE`；Android 上调用点直接走「无错误可排空」的等价实现。
    #[cfg(target_os = "linux")]
    pub(super) fn drain_udp_errors(
        &mut self,
        socket: usize,
        now: u64,
        failed: Option<(PmtuKey, usize)>,
        epochs: &BTreeMap<NodeId, EpochId>,
    ) -> bool {
        let mut drained = false;
        for _ in 0..PMTU_ERRORS_PER_POLL {
            let Ok(Some(error)) = native::mesh_udp_error(&self.sockets[socket]) else {
                break;
            };
            drained = true;
            self.apply_udp_error(socket, error, failed, now, epochs);
        }
        drained
    }

    pub(super) fn rebind_prune(&mut self) {
        let live: Vec<((u32, SocketAddr), TransportPathId)> = self
            .rebind_tuples
            .iter()
            .map(|(key, transport)| (*key, *transport))
            .collect();
        for (key, transport) in live {
            if self.rebindings.pending(transport).is_err() {
                self.rebind_tuples.remove(&key);
            }
        }
        self.rebind_probes
            .retain(|transport, _| self.rebindings.pending(*transport).is_ok());
    }

    /// Revocation, Neighbor failure or a retired Hop epoch: no candidate or cached probe may
    /// outlive the context that authorized it. The generation watermark is reclaimed only when the
    /// state machine confirms the peer has no pending candidate and no Active seat left.
    pub(super) fn rebind_drop_peer(&mut self, peer: NodeId, network: bee_core::NetworkId) {
        self.forget_udp_pmtu(|key| key.peer == peer);
        self.rebindings.invalidate_peer(network, peer);
        self.rebind_selected.retain(|(owner, _), _| *owner != peer);
        self.rebind_prune();
        let _ = self.rebindings.forget_peer(network, peer);
    }

    pub(super) fn rebind_gc(
        &mut self,
        now: u64,
        handshakes: impl Iterator<Item = (NodeId, SocketAddr)>,
    ) {
        self.rebindings.expire(now);
        self.rebind_prune();
        let mut pending: BTreeMap<NodeId, BTreeSet<SocketAddr>> = BTreeMap::new();
        for ((_, address), transport) in &self.rebind_tuples {
            if let Ok(entry) = self.rebindings.pending(*transport) {
                pending
                    .entry(entry.candidate.peer)
                    .or_default()
                    .insert(*address);
            }
        }
        // A published selection is only a send target while its verified pair is still live or a
        // candidate for the same tuple is still pending. Expired ports are dropped here, so churn
        // cannot leave a unvalidated destination; the Core generation watermark is untouched.
        let live: BTreeSet<(NodeId, u32, SocketAddr)> = self
            .neighbors
            .iter()
            .flat_map(|(peer, neighbor)| {
                neighbor
                    .validated
                    .iter()
                    .filter(|(_, until)| **until > now)
                    .map(move |((socket, address), _)| (*peer, *socket as u32, *address))
            })
            .collect();
        self.rebind_selected.retain(|(peer, socket), address| {
            live.contains(&(*peer, *socket, *address))
                || pending
                    .get(peer)
                    .is_some_and(|addresses| addresses.contains(address))
        });
        // An in-flight handshake keeps its own tuple addressable even when it is neither configured
        // nor validated yet: `transmit_on` and the reply lookup both key off this table, and the
        // attempt itself is already bounded by the handshake limits.
        let mut attempted: BTreeMap<NodeId, BTreeSet<SocketAddr>> = BTreeMap::new();
        for (peer, address) in handshakes {
            attempted.entry(peer).or_default().insert(address);
        }
        for (target, neighbor) in &mut self.neighbors {
            // Keep the table bounded: configured addresses, live selections, this peer's pending
            // candidates and the tuple of its in-flight handshake only, so port churn cannot leave
            // unvalidated entries.
            let keep: BTreeSet<SocketAddr> = neighbor
                .configured
                .iter()
                .copied()
                .chain(
                    neighbor
                        .validated
                        .iter()
                        .filter(|(_, until)| **until > now)
                        .map(|((_, address), _)| *address),
                )
                .chain(
                    self.rebind_selected
                        .iter()
                        .filter(|((peer, _), _)| peer == target)
                        .map(|(_, address)| *address),
                )
                .chain(pending.get(target).into_iter().flatten().copied())
                .chain(attempted.get(target).into_iter().flatten().copied())
                .collect();
            neighbor.endpoints.retain(|address| keep.contains(address));
        }
    }
    pub(super) fn rebind_observe_candidate(
        &mut self,
        observation: RebindObservation,
        stats: &mut Stats,
        interface: impl FnOnce() -> Result<u32>,
    ) -> Result<TransportPathId> {
        let RebindObservation {
            ingress,
            peer,
            socket,
            local,
            address,
            received_len,
            now,
            network,
        } = observation;
        let existing = self
            .rebindings
            .by_tuple_at(network, peer, socket, local, address, now);
        // Capacity is a pure precheck: a full table must not grow a candidate or an endpoint
        // placeholder, and a later insert cannot leave an orphan candidate behind.
        if existing.is_none() && !self.endpoint_capacity(peer, address) {
            return Err(Error::Transport(
                bee_core::TransportError::RebindEndpointCapacity,
            ));
        }
        let challenge = match existing {
            // A known tuple keeps its id, token and deadline; repeating it only adds credit.
            Some(pending) => pending.challenge,
            None => {
                let transport = self.next_transport;
                self.next_transport = transport
                    .checked_add(1)
                    .ok_or(Error::Invalid("TRANSPORT_ID_EXHAUSTED"))?;
                PathChallenge {
                    id: random()?,
                    candidate_id: u32::try_from(transport)
                        .map_err(|_| Error::Invalid("TRANSPORT_ID_EXHAUSTED"))?,
                    transport,
                    // One generation per seat, not per candidate: rivals share the next value.
                    generation: self
                        .rebindings
                        .current(network, peer, socket)
                        .map_or(1, |current| current.generation.saturating_add(1)),
                    network,
                    peer,
                    path: ingress.path,
                    path_generation: ingress.generation,
                    label: ingress.label,
                    hop_epoch: ingress.hop_epoch,
                    socket,
                    local_addr: local,
                    remote_addr: address,
                    token: random()?,
                    expires_at: now.saturating_add(REBIND_CHALLENGE_TTL_MS),
                }
            }
        };
        let observed = self.rebindings.observe(
            Observation {
                challenge,
                local_interface: interface()?,
                kind: if local.is_ipv6() {
                    TransportKind::Udp6
                } else {
                    TransportKind::Udp4
                },
                observed_external_addr: None,
                received_len: received_len as u16,
            },
            now,
        )?;
        stats.rebind_credited_bytes = stats
            .rebind_credited_bytes
            .saturating_add(received_len as u64);
        // Same mutable transaction as the successful observation: a newly created candidate can no
        // longer appear without its endpoint, and no placeholder is inserted before the candidate.
        // Reaching this error is already excluded by the pure capacity precheck above.
        if let Err(error) = self.rebind_endpoint(peer, address) {
            if !observed.existing {
                self.rebindings.invalidate_peer(network, peer);
                self.rebind_prune();
            }
            return Err(error);
        }
        self.rebind_tuples
            .insert((socket, address), observed.transport);
        if !observed.existing {
            stats.rebind_candidates += 1;
        }
        Ok(observed.transport)
    }

    pub(super) fn probe_challenge(
        &self,
        transport: TransportPathId,
    ) -> Result<Option<PathChallenge>> {
        if self.rebind_probes.contains_key(&transport) {
            return Ok(None);
        }
        Ok(Some(self.rebindings.pending(transport)?.challenge))
    }

    pub(super) fn record_probe(
        &mut self,
        transport: TransportPathId,
        packet: Datagram,
        now: u64,
        len: u16,
        stats: &mut Stats,
    ) {
        self.rebind_probes.insert(
            transport,
            RebindProbe {
                packet,
                next_at: now.saturating_add(RETRIES[0]),
                attempt: 0,
            },
        );
        stats.rebind_probes += 1;
        stats.rebind_probe_bytes = stats.rebind_probe_bytes.saturating_add(u64::from(len));
    }

    pub(super) fn due_rebind_probes(&self, now: u64) -> Vec<TransportPathId> {
        self.rebind_probes
            .iter()
            .filter(|(_, probe)| probe.next_at <= now)
            .map(|(transport, _)| *transport)
            .collect()
    }

    pub(super) fn prepare_rebind_retry(
        &mut self,
        transport: TransportPathId,
        now: u64,
    ) -> Result<Option<(Datagram, u16, usize, u64)>> {
        let Some(probe) = self.rebind_probes.get(&transport) else {
            return Ok(None);
        };
        if probe.attempt >= RETRIES.len() {
            self.rebind_probes.remove(&transport);
            return Ok(None);
        }
        let len = u16::try_from(probe.packet.bytes.len())
            .map_err(|_| Error::ControlState(bee_core::ControlStateError::TooLarge))?;
        let packet = probe.packet.clone();
        let attempt = probe.attempt + 1;
        let next_at = now.saturating_add(RETRIES[attempt.min(RETRIES.len() - 1)]);
        if self.rebindings.reserve_probe(transport, len, now).is_err() {
            // No credit for another copy: keep cached bytes and wait for real bytes.
            if let Some(probe) = self.rebind_probes.get_mut(&transport) {
                probe.next_at = next_at;
            }
            return Ok(None);
        }
        Ok(Some((packet, len, attempt, next_at)))
    }

    pub(super) fn finish_rebind_retry(
        &mut self,
        transport: TransportPathId,
        len: u16,
        attempt: usize,
        next_at: u64,
        stats: &mut Stats,
    ) {
        if let Some(probe) = self.rebind_probes.get_mut(&transport) {
            probe.attempt = attempt;
            probe.next_at = next_at;
        }
        stats.rebind_probes += 1;
        stats.rebind_probe_bytes = stats.rebind_probe_bytes.saturating_add(u64::from(len));
    }

    /// Read-only precheck of the candidate's probe credit. `reserve_probe` still performs the
    /// authoritative check under `&mut self`; this only avoids spending other budgets on a probe
    /// that cannot be paid for yet.
    pub(super) fn rebind_credit_allows(
        &self,
        transport: TransportPathId,
        len: u16,
        now: u64,
    ) -> Result<()> {
        let pending = self.rebindings.pending(transport)?;
        if now >= pending.candidate.expires_at {
            return Err(Error::Rebind(bee_core::RebindError::Expired));
        }
        if now >= pending.challenge.expires_at {
            return Err(Error::Rebind(bee_core::RebindError::ChallengeExpired));
        }
        if pending.sent_bytes.saturating_add(u64::from(len))
            > pending.received_bytes.saturating_mul(3)
        {
            return Err(Error::Rebind(bee_core::RebindError::ProbeCredit));
        }
        Ok(())
    }

    /// One already-pending, already-charged descriptor is the only reason to verify an
    /// unvalidated CONTROL frame without Cookie admission. Nothing else skips Cookie admission.
    /// A descriptor that exists for this tuple but carries a wrong id/token/path/candidate is a
    /// cheap rejection: it is counted and dropped before any Ed25519 work, never verified.
    pub(super) fn rebind_pending_for(
        &mut self,
        message_type: u8,
        payload: &[u8],
        endpoint: Endpoint,
        now: u64,
        network: bee_core::NetworkId,
        stats: &mut Stats,
    ) -> Result<bee_core::rebind::Pending> {
        let Ok(Payload::ProbeAck {
            id,
            path,
            challenge,
            candidate,
            ..
        }) = Payload::decode(message_type, payload)
        else {
            return Err(Error::Invalid("COOKIE_REQUIRED"));
        };
        let known = self
            .neighbors
            .iter()
            .find(|(_, neighbor)| neighbor.endpoints.contains(&endpoint.address))
            .map(|(id, _)| *id)
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let local = self
            .sockets
            .get(endpoint.socket)
            .and_then(|socket| socket.local_addr().ok())
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let pending = self
            .rebindings
            .by_tuple_at(
                network,
                known,
                endpoint.socket as u32,
                local,
                endpoint.address,
                now,
            )
            .ok_or(Error::Invalid("COOKIE_REQUIRED"))?;
        let expected = pending.challenge;
        if pending.attempts == 0
            || expected.expires_at <= now
            || expected.id != id
            || expected.path != path
            || expected.candidate_id != candidate
            || expected.token != challenge
        {
            stats.rebind_rejected += 1;
            return Err(Error::Rebind(bee_core::RebindError::ContextMismatch));
        }
        Ok(pending)
    }

    /// The same cheap rejection, for an ACK that reached a validated tuple instead of the pending
    /// one. A descriptor that exists but disagrees is counted before anything expensive runs.
    pub(super) fn rebind_ack_mismatch(
        &mut self,
        ingress: NodeId,
        endpoint: Endpoint,
        payload: &Payload,
        now: u64,
        network: bee_core::NetworkId,
        stats: &mut Stats,
    ) {
        let Payload::ProbeAck {
            id,
            path,
            candidate,
            challenge: token,
            ..
        } = payload
        else {
            return;
        };
        let Ok(local) = self
            .sockets
            .get(endpoint.socket)
            .ok_or(Error::Invalid("NO_SOCKET"))
            .and_then(|socket| socket.local_addr().map_err(Error::from))
        else {
            return;
        };
        let Some(pending) = self.rebindings.by_tuple_at(
            network,
            ingress,
            endpoint.socket as u32,
            local,
            endpoint.address,
            now,
        ) else {
            return;
        };
        let expected = pending.challenge;
        if expected.id != *id
            || expected.path != *path
            || expected.candidate_id != *candidate
            || expected.token != *token
            || expected.expires_at <= now
        {
            stats.rebind_rejected += 1;
        }
    }

    /// Commit the seat, invalidate both proofs and publish the tuple without an interleaving point.
    pub(super) fn rebind_confirm(
        &mut self,
        challenge: PathChallenge,
        now: u64,
        authorized: bool,
        stats: &mut Stats,
        on_commit: impl FnOnce(NodeId, usize),
    ) -> Result<()> {
        if !authorized || !self.neighbors.contains_key(&challenge.peer) {
            stats.rebind_rejected += 1;
            return Err(Error::Rebind(bee_core::RebindError::ContextStale));
        }
        let socket = usize::try_from(challenge.socket).map_err(|_| Error::Invalid("NO_SOCKET"))?;
        // Capacity of the per-peer verified table is checked before the commit, so a refused
        // publish cannot leave a seat advanced without a matching transport.
        let retained = self.neighbors[&challenge.peer]
            .validated
            .keys()
            .filter(|(index, _)| *index != socket)
            .count();
        if retained >= 4 {
            stats.rebind_rejected += 1;
            return Err(Error::Transport(bee_core::TransportError::EndpointLimited));
        }
        if let Err(error) = self.rebindings.commit(&challenge, now) {
            stats.rebind_rejected += 1;
            return Err(error);
        }
        let until = now.saturating_add(60_000);
        self.forget_udp_pmtu(|key| key.peer == challenge.peer && key.endpoint.socket == socket);
        self.rebind_selected
            .insert((challenge.peer, challenge.socket), challenge.remote_addr);
        // Existence was checked before committing the seat; no fallible step follows commit.
        let neighbor = self
            .neighbors
            .get_mut(&challenge.peer)
            .expect("checked before commit");
        // Replace only this local socket's verified pair; the other family keeps its own.
        neighbor.validated.retain(|(index, _), _| *index != socket);
        neighbor
            .validated
            .insert((socket, challenge.remote_addr), until);
        neighbor.endpoints.insert(challenge.remote_addr);
        // The cached challenge is spent; the descriptor itself may age out, and any repeat of
        // this ACK is already dead by generation comparison.
        self.rebind_probes.remove(&challenge.transport);
        self.rebind_prune();
        on_commit(challenge.peer, socket);
        stats.rebind_commits += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_udp_disables_fragmentation_for_both_families() {
        use std::os::windows::io::AsRawSocket;
        use windows::{
            Win32::Networking::WinSock::{
                IP_DONTFRAGMENT, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, SOCKET, getsockopt,
            },
            core::PSTR,
        };
        for (address, level, option) in [
            ("127.0.0.1:0", IPPROTO_IP.0, IP_DONTFRAGMENT),
            ("[::1]:0", IPPROTO_IPV6.0, IPV6_DONTFRAG),
        ] {
            let socket = std::net::UdpSocket::bind(address).unwrap();
            assert!(configure_windows_udp(&socket).unwrap());
            let mut value = [0u8; 4];
            let mut length = value.len() as i32;
            // SAFETY: 缓冲区及长度有效，socket 在调用期间保持打开。
            let result = unsafe {
                getsockopt(
                    SOCKET(socket.as_raw_socket() as usize),
                    level,
                    option,
                    PSTR(value.as_mut_ptr()),
                    &mut length,
                )
            };
            assert_eq!(result, 0);
            assert_eq!(length, 4);
            assert_ne!(u32::from_ne_bytes(value), 0);
        }
    }

    #[test]
    fn rebound_cgnat_endpoint_precedes_old_public_endpoint() {
        let identity = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 6]);
        trust.add(identity.public(), true, true);
        let mut node = Node::bind_trusted_lab(
            identity,
            trust,
            &[
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.2:0".parse().unwrap(),
            ],
        )
        .unwrap();
        let peer = [2; 32];
        let shared = "100.64.0.1:1234".parse().unwrap();
        let public = "116.148.100.112:1234".parse().unwrap();
        let transports = &mut node.transports;
        transports.insert_neighbor(peer, vec![shared, public], &Limits::default());
        let neighbor = transports.neighbors.get_mut(&peer).unwrap();
        neighbor.validated.insert((1, shared), 100);
        neighbor.validated.insert((0, public), 100);
        let select = |transports: &NeighborTransports| {
            transports
                .ready_data_endpoint(peer, 0, None, &BTreeMap::new(), |_| 0)
                .unwrap()
                .address
        };
        assert_eq!(select(transports), public);
        transports.rebind_selected.insert((peer, 1), shared);
        assert_eq!(select(transports), shared);
        transports.rebind_selected.remove(&(peer, 1));
        transports.rebind_selected.insert((peer, 0), public);
        assert_eq!(select(transports), public);
    }
}
