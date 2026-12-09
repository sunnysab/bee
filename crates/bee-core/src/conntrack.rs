//! 按 peering 上下文和发起方向跟踪已投送的包，所有时间均由调用方提供。
use crate::firewall::{AllowReason, Authorization, DenyReason, Direction, FirewallRule};
use crate::management::RuleId;
use crate::packet::{AddressFamily, Echo, PacketView, TcpHeader, TransportView};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const MAX_ENTRIES: usize = 4096;
const REAP_BATCH: usize = 32;
const TCP_SYN: Duration = Duration::from_secs(30);
const TCP_ESTABLISHED: Duration = Duration::from_secs(300);
const TCP_CLOSING: Duration = Duration::from_secs(30);
const UDP: Duration = Duration::from_secs(30);
const ECHO: Duration = Duration::from_secs(10);

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const ECN: u8 = 0xc0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Endpoints {
    Ports(u16, u16),
    Echo {
        identifier: u16,
        sequence: u16,
        request_type: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Flow {
    pub context: [u8; 32],
    pub direction: Direction,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    family: AddressFamily,
    endpoints: Endpoints,
}

impl Flow {
    pub(crate) fn from_packet(
        context: [u8; 32],
        direction: Direction,
        packet: PacketView<'_>,
        transport: TransportView<'_>,
    ) -> (Self, Segment) {
        let (endpoints, segment) = if let Some((src, dst)) = transport.ports() {
            (
                Endpoints::Ports(src, dst),
                transport.tcp().map_or(Segment::Udp, Segment::Tcp),
            )
        } else {
            let echo = transport
                .echo()
                .expect("firewall_transport 只接收支持的协议");
            let request_type = match echo.kind {
                0 => 8,
                129 => 128,
                kind => kind,
            };
            (
                Endpoints::Echo {
                    identifier: echo.identifier,
                    sequence: echo.sequence,
                    request_type,
                },
                Segment::Echo(echo),
            )
        };
        (
            Self {
                context,
                direction,
                source: packet.source(),
                destination: packet.destination(),
                protocol: transport.protocol(),
                family: packet.family(),
                endpoints,
            },
            segment,
        )
    }

    pub(crate) fn ports(self) -> Option<(u16, u16)> {
        match self.endpoints {
            Endpoints::Ports(src, dst) => Some((src, dst)),
            Endpoints::Echo { .. } => None,
        }
    }

    pub(crate) fn echo_request_type(self) -> Option<u8> {
        match self.endpoints {
            Endpoints::Ports(..) => None,
            Endpoints::Echo { request_type, .. } => Some(request_type),
        }
    }

    fn reverse(self) -> Self {
        Self {
            direction: self.direction.reverse(),
            source: self.destination,
            destination: self.source,
            endpoints: match self.endpoints {
                Endpoints::Ports(src, dst) => Endpoints::Ports(dst, src),
                echo => echo,
            },
            ..self
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Segment {
    Tcp(TcpHeader),
    Udp,
    Echo(Echo),
}

impl Segment {
    pub(crate) fn start(self, now: Instant) -> Option<Update> {
        match self {
            Self::Tcp(tcp) if syn(tcp, false) => {
                keep(FlowState::SynSent(tcp.sequence), now, TCP_SYN)
            }
            Self::Udp => keep(FlowState::Udp, now, UDP),
            Self::Echo(echo) if echo.request => keep(FlowState::Echo, now, ECHO),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FlowState {
    SynSent(u32),
    SynReceived {
        init: u32,
        reply: u32,
    },
    Established {
        ack: [u32; 2],
        syn: [u32; 2],
    },
    HalfClosed {
        ack: [u32; 2],
        syn: [u32; 2],
        fin: [Option<u32>; 2],
    },
    Closing {
        ack: [u32; 2],
        syn: [u32; 2],
        fin: [Option<u32>; 2],
    },
    Udp,
    Echo,
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    state: FlowState,
    deadline: Instant,
    pub policy_cutoff: Option<Instant>,
    pub wall_deadline: u64,
    version: u64,
}

impl Entry {
    fn expiry(self) -> Instant {
        self.policy_cutoff
            .map_or(self.deadline, |cutoff| cutoff.min(self.deadline))
    }

    pub(crate) fn advance(self, segment: Segment, reverse: bool, now: Instant) -> Option<Update> {
        let deadline = self.deadline;
        let retain = |state| Some(Update::Keep { state, deadline });
        match (self.state, segment) {
            (FlowState::SynSent(init), Segment::Tcp(tcp)) => {
                if !reverse && syn(tcp, false) && tcp.sequence == init {
                    retain(self.state)
                } else if reverse && tcp.acknowledgement == init.wrapping_add(1) {
                    if syn(tcp, true) {
                        keep(
                            FlowState::SynReceived {
                                init,
                                reply: tcp.sequence,
                            },
                            now,
                            TCP_SYN,
                        )
                    } else if reset(tcp) && tcp.flags & ACK != 0 {
                        Some(Update::Remove)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            (FlowState::SynReceived { init, reply }, Segment::Tcp(tcp)) => {
                let (init_next, reply_next) = (init.wrapping_add(1), reply.wrapping_add(1));
                if reverse {
                    if tcp.acknowledgement != init_next {
                        return None;
                    }
                    if syn(tcp, true) && tcp.sequence == reply {
                        retain(self.state)
                    } else if reset(tcp) && tcp.flags & ACK != 0 {
                        Some(Update::Remove)
                    } else {
                        None
                    }
                } else if syn(tcp, false) && tcp.sequence == init {
                    retain(self.state)
                } else if tcp.sequence != init_next {
                    None
                } else if reset(tcp) {
                    Some(Update::Remove)
                } else if tcp.flags & (SYN | RST | ACK) == ACK && tcp.acknowledgement == reply_next
                {
                    tcp_stream(
                        [reply_next, init_next],
                        [init, reply],
                        [None; 2],
                        tcp,
                        false,
                        None,
                        now,
                    )
                } else {
                    None
                }
            }
            (
                FlowState::Established {
                    ack,
                    syn: [init, reply],
                },
                Segment::Tcp(tcp),
            ) => {
                // 最后一个 ACK 已投送后，响应端仍可能重发之前的 SYN-ACK。
                if reverse
                    && syn(tcp, true)
                    && tcp.sequence == reply
                    && tcp.acknowledgement == init.wrapping_add(1)
                {
                    retain(self.state)
                } else {
                    tcp_stream(ack, [init, reply], [None; 2], tcp, reverse, None, now)
                }
            }
            (
                FlowState::HalfClosed { ack, syn, fin } | FlowState::Closing { ack, syn, fin },
                Segment::Tcp(tcp),
            ) => tcp_stream(ack, syn, fin, tcp, reverse, Some(deadline), now),
            (FlowState::Udp, Segment::Udp) if reverse => retain(self.state),
            (FlowState::Udp, Segment::Udp) => keep(FlowState::Udp, now, UDP),
            (FlowState::Echo, Segment::Echo(echo)) if echo.request => retain(self.state),
            (FlowState::Echo, Segment::Echo(_)) => Some(Update::Remove),
            _ => None,
        }
    }
}

pub(crate) enum Update {
    Keep { state: FlowState, deadline: Instant },
    Remove,
}

fn keep(state: FlowState, now: Instant, duration: Duration) -> Option<Update> {
    Some(Update::Keep {
        state,
        deadline: now.checked_add(duration)?,
    })
}

fn syn(tcp: TcpHeader, with_ack: bool) -> bool {
    let expected = if with_ack { SYN | ACK } else { SYN };
    tcp.flags & !ECN == expected && tcp.payload_len == 0
}

fn reset(tcp: TcpHeader) -> bool {
    tcp.flags & !ACK == RST && tcp.payload_len == 0
}

fn later(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn tcp_stream(
    mut ack: [u32; 2],
    syn: [u32; 2],
    mut fin: [Option<u32>; 2],
    tcp: TcpHeader,
    reverse: bool,
    deadline: Option<Instant>,
    now: Instant,
) -> Option<Update> {
    let side = usize::from(reverse);
    let peer = 1 - side;
    if reset(tcp) {
        return (tcp.sequence == ack[peer]).then_some(Update::Remove);
    }
    if tcp.flags & (SYN | RST | ACK) != ACK {
        return None;
    }
    let both_closed = fin.iter().all(Option::is_some);
    let side_open = fin[side].is_none();
    let is_fin = tcp.flags & FIN != 0;
    let end = tcp
        .sequence
        .wrapping_add(u32::from(tcp.payload_len) + u32::from(is_fin));
    if let Some(previous_fin) = fin[side] {
        if (is_fin && end != previous_fin) || later(end, previous_fin) {
            return None;
        }
    } else if is_fin {
        fin[side] = Some(end);
    }
    if later(tcp.acknowledgement, ack[side]) {
        ack[side] = tcp.acknowledgement;
    }
    let retain = |state| {
        Some(Update::Keep {
            state,
            deadline: deadline?,
        })
    };
    match fin {
        [None, None] => keep(FlowState::Established { ack, syn }, now, TCP_ESTABLISHED),
        [Some(_), Some(_)] => {
            let state = FlowState::Closing { ack, syn, fin };
            if both_closed {
                retain(state)
            } else {
                keep(state, now, TCP_CLOSING)
            }
        }
        _ => {
            let state = FlowState::HalfClosed { ack, syn, fin };
            if side_open && (is_fin || tcp.payload_len != 0) {
                keep(state, now, TCP_ESTABLISHED)
            } else {
                retain(state)
            }
        }
    }
}

#[derive(Default)]
struct ScopePolicy {
    version: u64,
    authorization_cutoff: Option<Instant>,
    // 在连接回收后保留同一规则的期限。变更其他规则不延长这条规则。
    rule_cutoffs: HashMap<(RuleId, u64), Option<Instant>>,
}

fn shorten_cutoff(cutoff: &mut Option<Instant>, wall_deadline: u64, wall: u64, now: Instant) {
    if let Some(candidate) =
        now.checked_add(Duration::from_secs(wall_deadline.saturating_sub(wall)))
    {
        *cutoff = Some(cutoff.map_or(candidate, |old| old.min(candidate)));
    }
}

pub struct Conntrack {
    entries: HashMap<Flow, Entry>,
    expirations: BTreeSet<(Instant, Flow)>,
    policies: HashMap<[u8; 32], ScopePolicy>,
    capacity: usize,
    capacity_rejections: u64,
}

impl Conntrack {
    /// 容量为 0 时拒绝所有新连接；大于编译上限的值按上限处理。
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            expirations: BTreeSet::new(),
            policies: HashMap::new(),
            capacity: capacity.min(MAX_ENTRIES),
            capacity_rejections: 0,
        }
    }

    pub fn capacity_rejections(&self) -> u64 {
        self.capacity_rejections
    }

    pub(crate) fn note_capacity_rejection(&mut self) {
        self.capacity_rejections = self.capacity_rejections.saturating_add(1);
    }

    pub(crate) fn is_full_for(&self, key: Flow) -> bool {
        self.entries.len() >= self.capacity && !self.entries.contains_key(&key)
    }

    /// 每次至多移除 32 条到期记录。查询也直接核对期限，不借用尚未回收的记录。
    pub fn reap(&mut self, now: Instant) -> usize {
        let mut count = 0;
        for _ in 0..REAP_BATCH {
            let Some(&(expires, key)) = self
                .expirations
                .first()
                .filter(|(expires, _)| *expires <= now)
            else {
                break;
            };
            self.expirations.remove(&(expires, key));
            self.entries.remove(&key);
            count += 1;
        }
        count
    }

    pub(crate) fn observe_policy(
        &mut self,
        scope: [u8; 32],
        auth: Authorization,
        rules: &[FirewallRule],
        now: Instant,
    ) -> Result<Option<Instant>, DenyReason> {
        let policy = self.policies.entry(scope).or_insert_with(|| ScopePolicy {
            version: auth.version,
            ..ScopePolicy::default()
        });
        if auth.version < policy.version {
            return Err(DenyReason::AuthorizationExpired);
        }
        let rules = rules.iter().filter(|rule| rule.context == scope);
        if auth.version > policy.version {
            self.entries.retain(|flow, entry| {
                if flow.context != scope {
                    return true;
                }
                self.expirations.remove(&(entry.expiry(), *flow));
                false
            });
            policy.version = auth.version;
            policy.authorization_cutoff = None;
            policy.rule_cutoffs.retain(|&(id, wall_deadline), _| {
                rules
                    .clone()
                    .any(|rule| rule.rule == id && rule.valid_until == wall_deadline)
            });
        }
        for rule in rules {
            shorten_cutoff(
                policy
                    .rule_cutoffs
                    .entry((rule.rule, rule.valid_until))
                    .or_default(),
                rule.valid_until,
                auth.wall_now,
                now,
            );
        }
        shorten_cutoff(
            &mut policy.authorization_cutoff,
            auth.valid_until,
            auth.wall_now,
            now,
        );
        if policy
            .authorization_cutoff
            .is_some_and(|cutoff| cutoff <= now)
        {
            return Err(DenyReason::AuthorizationExpired);
        }
        Ok(policy.authorization_cutoff)
    }

    pub(crate) fn rule_cutoff(&self, rule: &FirewallRule) -> Option<Instant> {
        self.policies[&rule.context].rule_cutoffs[&(rule.rule, rule.valid_until)]
    }

    pub(crate) fn classify(
        &self,
        flow: Flow,
        segment: Segment,
        auth: Authorization,
        now: Instant,
    ) -> (Flow, Option<Entry>, AllowReason) {
        let live = |key| {
            self.entries.get(&key).copied().filter(|entry| {
                entry.version == auth.version
                    && auth.wall_now < entry.wall_deadline
                    && now < entry.expiry()
            })
        };
        let reverse = flow.reverse();
        if matches!(segment, Segment::Echo(Echo { request: false, .. })) {
            return (reverse, live(reverse), AllowReason::Reply);
        }
        if let Some(entry) = live(flow) {
            return (flow, Some(entry), AllowReason::Initiator);
        }
        if !matches!(segment, Segment::Echo(_))
            && let Some(entry) = live(reverse)
        {
            return (reverse, Some(entry), AllowReason::Reply);
        }
        (flow, None, AllowReason::NewFlow)
    }

    pub(crate) fn pending(
        &mut self,
        key: Flow,
        update: Update,
        version: u64,
        wall_deadline: u64,
        policy_cutoff: Option<Instant>,
    ) -> Pending<'_> {
        let entry = match update {
            Update::Keep { state, deadline } => Some(Entry {
                state,
                deadline,
                version,
                wall_deadline,
                policy_cutoff,
            }),
            Update::Remove => None,
        };
        Pending {
            table: self,
            key,
            entry,
        }
    }
}

/// 丢弃本值不会新建、刷新或关闭任何连接。
#[must_use]
pub struct Pending<'a> {
    table: &'a mut Conntrack,
    key: Flow,
    entry: Option<Entry>,
}

impl Pending<'_> {
    pub fn commit(self) {
        if let Some(old) = self.table.entries.remove(&self.key) {
            self.table.expirations.remove(&(old.expiry(), self.key));
        }
        if let Some(entry) = self.entry {
            self.table.entries.insert(self.key, entry);
            self.table.expirations.insert((entry.expiry(), self.key));
        }
    }
}
