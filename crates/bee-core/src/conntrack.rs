//! 按 peering 上下文和发起方向跟踪已投送的包，所有时间均由调用方提供。
use crate::firewall::{
    self, AllowReason, Authorization, DenyReason, Direction, FirewallRule, RuleSet, Verdict,
};
use crate::management::RuleId;
use crate::packet::{AddressFamily, Echo, PacketView, TcpHeader, TransportView};
use crate::peering::{NetworkPairId, PeerLinkId, Role};
use crate::{NodeId, SessionScope};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_ENTRIES: usize = 4096;
const MAX_DYNAMIC_ENTRIES: usize = 4096;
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

/// 动态跨网流在接收网络一侧的归属。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowOwner {
    pub pair: NetworkPairId,
    pub foreign_member: NodeId,
    pub ingress_gateway: NodeId,
    pub link: PeerLinkId,
}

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

/// 当前连续授权下，本机已确认的动态会话。代次仅由本地链路在提交时递增。
#[derive(Clone, Copy, Debug)]
pub struct DynamicLease {
    pub generation: u64,
    pub valid_until: u64,
    pub deadline: Instant,
}

#[derive(Default)]
struct ScopePolicy {
    version: u64,
    static_cutoff: Option<Instant>,
    dynamic_lease: Option<DynamicLease>,
    // 同一规则集、同一墙钟秒内，后续包只能得到更晚的截止时间。
    observed: Option<(Arc<[FirewallRule]>, u64, Instant)>,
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
    // 只有动态入站流分配归属表项，且不占用原有容量。
    owners: HashMap<Flow, FlowOwner>,
    expirations: BTreeSet<(Instant, Flow)>,
    policies: HashMap<[u8; 32], ScopePolicy>,
    capacity: usize,
    capacity_rejections: u64,
    // 仅在一次防火墙判定期间选择新流的容量。
    dynamic_ingress: bool,
}

impl Conntrack {
    /// `capacity` 限制无归属连接的数量，大于编译上限的值按上限处理。
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            owners: HashMap::new(),
            expirations: BTreeSet::new(),
            policies: HashMap::new(),
            capacity: capacity.min(MAX_ENTRIES),
            capacity_rejections: 0,
            dynamic_ingress: false,
        }
    }

    /// 入站须提供已核验的 `SessionScope`；出站传入 `None`。
    /// 新流通过容量检查后，归属随投送结果一并提交。
    pub fn evaluate<'a>(
        &'a mut self,
        context: [u8; 32],
        packet: PacketView<'_>,
        direction: Direction,
        rules: &RuleSet,
        (authorization, now): (Authorization, Instant),
        ingress: Option<&'a SessionScope>,
    ) -> Verdict<'a> {
        let link = match ingress {
            Some(SessionScope::Dynamic(link))
                if link.local_role == Role::Gateway && link.remote_role == Role::Member =>
            {
                Some(link)
            }
            _ => None,
        };
        if let Some(link) = link
            && (direction != Direction::RemoteToLocal
                || !link.context().is_ok_and(|id| id.bytes() == context))
        {
            return Verdict::Deny(DenyReason::InvalidScope);
        }
        self.dynamic_ingress = link.is_some();
        let result =
            match firewall::evaluate(self, context, packet, direction, rules, authorization, now) {
                Verdict::Allow { reason, change } => Ok((reason, change.key, change.entry)),
                Verdict::Deny(reason) => Err(reason),
            };
        self.dynamic_ingress = false;
        match result {
            Ok((reason, key, entry)) => Verdict::Allow {
                reason,
                change: Pending {
                    table: self,
                    key,
                    entry,
                    ownership: if reason == AllowReason::NewFlow {
                        Ownership::Replace(link)
                    } else {
                        Ownership::Retain
                    },
                },
            },
            Err(reason) => Verdict::Deny(reason),
        }
    }

    pub fn capacity_rejections(&self) -> u64 {
        self.capacity_rejections
    }

    pub(crate) fn note_capacity_rejection(&mut self) {
        self.capacity_rejections = self.capacity_rejections.saturating_add(1);
    }

    pub(crate) fn is_full_for(&self, key: Flow) -> bool {
        let owned = self.owners.contains_key(&key);
        if self.dynamic_ingress {
            !owned && self.owners.len() >= MAX_DYNAMIC_ENTRIES
        } else {
            (owned || !self.entries.contains_key(&key))
                && self.entries.len() - self.owners.len() >= self.capacity
        }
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
            self.owners.remove(&key);
            count += 1;
        }
        count
    }

    /// 仅用于地址归属及会话不变时的连续策略更新。保留未触及的流及原期限。
    /// 跳过版本时清空该上下文。调用方须传入完整的新旧规则集及受 ACL 变更影响的成员地址。
    pub fn advance_firewall(
        &mut self,
        scope: [u8; 32],
        version: u64,
        before: &RuleSet,
        after: &RuleSet,
        affected: &[IpAddr],
    ) {
        self.advance_policy(scope, version, Some(before), after, affected);
    }

    fn advance_policy(
        &mut self,
        scope: [u8; 32],
        version: u64,
        before: Option<&RuleSet>,
        after: &RuleSet,
        affected: &[IpAddr],
    ) -> &mut ScopePolicy {
        let policy = self.policies.entry(scope).or_insert_with(|| ScopePolicy {
            version,
            ..ScopePolicy::default()
        });
        if version <= policy.version {
            return policy;
        }
        let changed = before
            .filter(|_| policy.version.checked_add(1) == Some(version))
            .map(|old| {
                let old: HashSet<_> = old.entries.iter().collect();
                let new: HashSet<_> = after.entries.iter().collect();
                old.symmetric_difference(&new).copied().collect::<Vec<_>>()
            });
        if changed.is_none() {
            policy.static_cutoff = None;
            policy.dynamic_lease = None;
        }
        self.entries.retain(|flow, entry| {
            if flow.context != scope {
                return true;
            }
            if entry.version == policy.version
                && !affected.contains(&flow.source)
                && !affected.contains(&flow.destination)
                && changed
                    .as_ref()
                    .is_some_and(|rules| !rules.iter().any(|rule| rule.matches(*flow)))
            {
                entry.version = version;
                return true;
            }
            self.expirations.remove(&(entry.expiry(), *flow));
            self.owners.remove(flow);
            false
        });
        policy.version = version;
        let retained: HashSet<_> = after
            .entries
            .iter()
            .filter(|r| r.context == scope)
            .map(|r| (r.rule, r.valid_until))
            .collect();
        policy.rule_cutoffs.retain(|key, _| retained.contains(key));
        policy.observed = None;
        policy
    }

    pub(crate) fn observe_policy(
        &mut self,
        scope: [u8; 32],
        auth: Authorization,
        rules: &RuleSet,
        now: Instant,
    ) -> Result<Option<Instant>, DenyReason> {
        let policy = self.advance_policy(scope, auth.version, None, rules, &[]);
        if auth.version < policy.version {
            return Err(DenyReason::AuthorizationExpired);
        }
        let observed = policy.observed.as_ref().is_some_and(|(entries, wall, at)| {
            *wall == auth.wall_now && *at <= now && Arc::ptr_eq(entries, &rules.entries)
        });
        if !observed {
            for rule in rules.entries.iter().filter(|rule| rule.context == scope) {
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
            policy.observed = Some((Arc::clone(&rules.entries), auth.wall_now, now));
        }
        if let Some(lease) = auth.dynamic_lease {
            if policy.static_cutoff.is_some()
                || auth.wall_now >= auth.valid_until
                || lease.generation == 0
                || lease.deadline <= now
                || lease.valid_until <= auth.wall_now
            {
                return Err(DenyReason::AuthorizationExpired);
            }
            // 两次投送之间可能完成多次续签；是否连续由提交 READY 的一方判定。
            let current = policy.dynamic_lease.get_or_insert(lease);
            if lease.generation > current.generation {
                *current = lease;
            }
            if current.deadline <= now || current.valid_until <= auth.wall_now {
                return Err(DenyReason::AuthorizationExpired);
            }
            // 动态授权按 scope 核对，连接只记录规则和协议期限。
            return Ok(None);
        }
        if policy.dynamic_lease.is_some() {
            return Err(DenyReason::AuthorizationExpired);
        }
        shorten_cutoff(
            &mut policy.static_cutoff,
            auth.valid_until,
            auth.wall_now,
            now,
        );
        if policy.static_cutoff.is_some_and(|cutoff| cutoff <= now) {
            return Err(DenyReason::AuthorizationExpired);
        }
        Ok(policy.static_cutoff)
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
            ownership: Ownership::Retain,
        }
    }
}

/// 丢弃本值不会新建、刷新或关闭任何连接。
#[must_use]
pub struct Pending<'a> {
    table: &'a mut Conntrack,
    key: Flow,
    entry: Option<Entry>,
    ownership: Ownership<'a>,
}

enum Ownership<'a> {
    Retain,
    Replace(Option<&'a PeerLinkId>),
}

impl Pending<'_> {
    /// 查询已通过防火墙的续包或回包对应的归属。
    pub fn flow_owner(&self) -> Option<FlowOwner> {
        match self.ownership {
            Ownership::Retain => self.table.owners.get(&self.key).copied(),
            Ownership::Replace(_) => None,
        }
    }

    /// 成功投送后更新流状态和归属；续包保留原归属，关闭时一并删除。
    pub fn commit(self) {
        if let Some(old) = self.table.entries.remove(&self.key) {
            self.table.expirations.remove(&(old.expiry(), self.key));
        }
        if let Some(entry) = self.entry {
            self.table.entries.insert(self.key, entry);
            self.table.expirations.insert((entry.expiry(), self.key));
            match self.ownership {
                Ownership::Retain => {}
                Ownership::Replace(Some(link)) => {
                    self.table.owners.insert(
                        self.key,
                        FlowOwner {
                            pair: link.pair,
                            foreign_member: link.remote_node,
                            ingress_gateway: link.local_node,
                            link: *link,
                        },
                    );
                }
                Ownership::Replace(None) => {
                    self.table.owners.remove(&self.key);
                }
            }
        } else {
            self.table.owners.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::Effect;
    use crate::routing::CidrPrefix;

    fn link() -> PeerLinkId {
        PeerLinkId {
            pair: NetworkPairId::derive([1; 6], &[1; 32], [2; 6], &[2; 32]).unwrap(),
            local_network: [1; 6],
            remote_network: [2; 6],
            local_root: [1; 32],
            remote_root: [2; 32],
            local_node: [3; 32],
            remote_node: [4; 32],
            local_role: Role::Gateway,
            remote_role: Role::Member,
        }
    }

    fn udp(reverse: bool, port: u16) -> [u8; 28] {
        let mut packet = [0; 28];
        packet[0] = 0x45;
        packet[3] = 28;
        packet[9] = 17;
        let (src, dst, sport, dport) = if reverse {
            (1, 2, 8443, port)
        } else {
            (2, 1, port, 8443)
        };
        packet[12..20].copy_from_slice(&[10, src, 0, 5, 10, dst, 0, 5]);
        packet[20..22].copy_from_slice(&sport.to_be_bytes());
        packet[22..24].copy_from_slice(&dport.to_be_bytes());
        packet[25] = 8;
        packet
    }

    const AUTH: Authorization = Authorization {
        dynamic_lease: None,
        wall_now: 100,
        valid_until: 1000,
        version: 1,
    };

    fn evaluate<'a>(
        table: &'a mut Conntrack,
        scope: &'a SessionScope,
        reverse: bool,
        port: u16,
        auth: Authorization,
        now: Instant,
    ) -> Verdict<'a> {
        let context = match scope {
            SessionScope::Dynamic(link) => link.context().unwrap().bytes(),
            _ => scope.bytes(),
        };
        let rule = FirewallRule {
            context,
            rule: [1; 16].try_into().unwrap(),
            priority: 0,
            init_direction: Direction::RemoteToLocal,
            src: CidrPrefix::new([10, 2, 0, 0].into(), 24).unwrap(),
            dst: CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap(),
            protocol: 17,
            src_ports: (0, 0),
            dst_ports: (8443, 8443),
            icmp_type: 0,
            icmp_code: 0,
            effect: Effect::Allow,
            valid_until: 1000,
        };
        let direction = if reverse {
            Direction::LocalToRemote
        } else {
            Direction::RemoteToLocal
        };
        table.evaluate(
            context,
            PacketView::parse(&udp(reverse, port)).unwrap(),
            direction,
            &RuleSet::from_iter([rule]),
            (auth, now),
            (!reverse).then_some(scope),
        )
    }

    fn allowed(verdict: Verdict<'_>, expected: AllowReason) -> Pending<'_> {
        match verdict {
            Verdict::Allow { reason, change } => {
                assert_eq!(reason, expected);
                change
            }
            Verdict::Deny(reason) => panic!("拒绝了预期应当允许的包：{reason:?}"),
        }
    }

    #[test]
    fn peering_dynamic_flow_records_owner_on_delivery() {
        let link = link();
        let scope = SessionScope::Dynamic(link);
        let owner = FlowOwner {
            pair: link.pair,
            foreign_member: link.remote_node,
            ingress_gateway: link.local_node,
            link,
        };
        let now = Instant::now();
        let mut table = Conntrack::new(MAX_ENTRIES);
        assert!(matches!(
            evaluate(&mut table, &scope, false, 30000, AUTH, now),
            Verdict::Allow {
                reason: AllowReason::NewFlow,
                ..
            }
        ));
        assert!(table.entries.is_empty());
        assert!(table.owners.is_empty());
        allowed(
            evaluate(&mut table, &scope, false, 30000, AUTH, now),
            AllowReason::NewFlow,
        )
        .commit();
        for _ in 0..2 {
            let change = allowed(
                evaluate(&mut table, &scope, true, 30000, AUTH, now),
                AllowReason::Reply,
            );
            assert_eq!(change.flow_owner(), Some(owner));
            change.commit();
        }
        assert_eq!(table.reap(now + UDP), 1);
        assert!(table.owners.is_empty());
    }

    #[test]
    fn peering_member_and_static_flows_have_no_owner() {
        let now = Instant::now();
        for scope in [
            SessionScope::Member([1; 6]),
            SessionScope::Peering(link().context().unwrap()),
        ] {
            let mut table = Conntrack::new(MAX_ENTRIES);
            allowed(
                evaluate(&mut table, &scope, false, 30000, AUTH, now),
                AllowReason::NewFlow,
            )
            .commit();
            let change = allowed(
                evaluate(&mut table, &scope, true, 30000, AUTH, now),
                AllowReason::Reply,
            );
            assert_eq!(change.flow_owner(), None);
            change.commit();
            assert_eq!(table.owners.capacity(), 0);
        }
    }

    #[test]
    fn peering_same_tuple_uses_separate_gateway_contexts() {
        let a = SessionScope::Dynamic(link());
        let b = SessionScope::Dynamic(PeerLinkId {
            local_node: [5; 32],
            ..link()
        });
        let now = Instant::now();
        let mut table = Conntrack::new(MAX_ENTRIES);
        for scope in [&a, &b] {
            allowed(
                evaluate(&mut table, scope, false, 30000, AUTH, now),
                AllowReason::NewFlow,
            )
            .commit();
        }
        let updated = Authorization {
            version: AUTH.version + 1,
            ..AUTH
        };
        assert!(matches!(
            evaluate(&mut table, &a, true, 30000, updated, now),
            Verdict::Deny(_)
        ));
        let change = allowed(
            evaluate(&mut table, &b, true, 30000, AUTH, now),
            AllowReason::Reply,
        );
        assert_eq!(
            change.flow_owner().map(|owner| owner.ingress_gateway),
            Some([5; 32])
        );
        change.commit();
        assert_eq!(table.owners.len(), 1);
    }

    #[test]
    fn peering_dynamic_and_ordinary_capacities_are_independent() {
        let now = Instant::now();
        let dynamic = SessionScope::Dynamic(link());
        let ordinary = SessionScope::Member([1; 6]);
        let mut table = Conntrack::new(2);
        allowed(
            evaluate(&mut table, &ordinary, false, 30000, AUTH, now),
            AllowReason::NewFlow,
        )
        .commit();
        for port in 1..=u16::try_from(MAX_DYNAMIC_ENTRIES).unwrap() {
            allowed(
                evaluate(&mut table, &dynamic, false, port, AUTH, now),
                AllowReason::NewFlow,
            )
            .commit();
        }
        assert!(matches!(
            evaluate(&mut table, &dynamic, false, 5000, AUTH, now),
            Verdict::Deny(DenyReason::Capacity)
        ));
        allowed(
            evaluate(&mut table, &ordinary, false, 30001, AUTH, now),
            AllowReason::NewFlow,
        )
        .commit();
        assert!(matches!(
            evaluate(&mut table, &ordinary, false, 30002, AUTH, now),
            Verdict::Deny(DenyReason::Capacity)
        ));
        allowed(
            evaluate(&mut table, &dynamic, true, 1, AUTH, now),
            AllowReason::Reply,
        )
        .commit();
        assert_eq!(table.reap(now + UDP), REAP_BATCH);
        allowed(
            evaluate(&mut table, &dynamic, false, 5000, AUTH, now + UDP),
            AllowReason::NewFlow,
        )
        .commit();
        assert_eq!(table.capacity_rejections(), 2);

        let mut table = Conntrack::new(1);
        allowed(
            evaluate(&mut table, &ordinary, false, 30000, AUTH, now),
            AllowReason::NewFlow,
        )
        .commit();
        allowed(
            evaluate(&mut table, &dynamic, false, 5000, AUTH, now),
            AllowReason::NewFlow,
        )
        .commit();
        assert_eq!(table.owners.len(), 1);
        assert_eq!(table.entries.len(), 2);
    }
}
