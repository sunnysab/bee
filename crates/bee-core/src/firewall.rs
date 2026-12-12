//! Peering 防火墙。调用方先验证入口身份、地址归属、前缀和其他逐包策略。
use crate::conntrack::{Conntrack, Flow, Pending, Update};
use crate::management::{Effect, RuleId};
use crate::packet::PacketView;
use crate::routing::CidrPrefix;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Direction {
    LocalToRemote = 1,
    RemoteToLocal = 2,
}

impl Direction {
    pub(crate) fn reverse(self) -> Self {
        match self {
            Self::LocalToRemote => Self::RemoteToLocal,
            Self::RemoteToLocal => Self::LocalToRemote,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    pub context: [u8; 32],
    pub rule: RuleId,
    pub priority: u16,
    pub init_direction: Direction,
    pub src: CidrPrefix,
    pub dst: CidrPrefix,
    pub protocol: u8,
    pub src_ports: (u16, u16),
    pub dst_ports: (u16, u16),
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub effect: Effect,
    pub valid_until: u64,
}

impl FirewallRule {
    pub fn is_valid(&self) -> bool {
        let ipv4 = self.src.addr().is_ipv4();
        let no_ports = self.src_ports == (0, 0) && self.dst_ports == (0, 0);
        let valid_ports = |(first, last)| (first, last) == (0, 0) || (first != 0 && first <= last);
        self.context != [0; 32]
            && self.rule != [0; 16]
            && self.valid_until != 0
            && ipv4 == self.dst.addr().is_ipv4()
            && self.icmp_code == 0
            && match self.protocol {
                6 | 17 => {
                    self.icmp_type == 0
                        && valid_ports(self.src_ports)
                        && valid_ports(self.dst_ports)
                }
                // Echo 规则按发起方匹配；对应的回复由连接跟踪处理。
                1 => ipv4 && no_ports && self.icmp_type == 8,
                58 => !ipv4 && no_ports && self.icmp_type == 128,
                _ => false,
            }
    }

    fn matches(&self, flow: Flow) -> bool {
        self.context == flow.context
            && self.init_direction == flow.direction
            && self.src.contains(flow.source)
            && self.dst.contains(flow.destination)
            && self.protocol == flow.protocol
            && match flow.ports() {
                Some((src, dst)) => {
                    port_matches(self.src_ports, src) && port_matches(self.dst_ports, dst)
                }
                None => flow.echo_request_type() == Some(self.icmp_type),
            }
    }
}

fn port_matches((first, last): (u16, u16), port: u16) -> bool {
    (first, last) == (0, 0) || (first..=last).contains(&port)
}

#[derive(Clone, Copy, Debug)]
pub struct Authorization {
    pub wall_now: u64,
    /// 调用方已核验的会话、成员租约和其他授权的最早墙钟期限，右开区间。
    pub valid_until: u64,
    /// 每个 scope 的授权版本。撤权或改变配置时递增；同一 scope 不复用旧版本。
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowReason {
    NewFlow,
    Initiator,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    InvalidScope,
    AuthorizationExpired,
    UntrackablePacket,
    InvalidRules,
    RuleDenied,
    NoMatchingRule,
    UnexpectedPacket,
    Capacity,
}

mod related;
pub use related::allows_related;

#[must_use]
pub enum Verdict<'a> {
    Allow {
        reason: AllowReason,
        change: Pending<'a>,
    },
    Deny(DenyReason),
}

/// 使用发起侧原始地址与端口检查当前规则。只在最终投送成功后提交许可；排队时丢弃许可，
/// 并在出队时用当时的规则和授权重新判定。`now` 来自调用方的同一单调时钟。
pub fn evaluate<'a>(
    table: &'a mut Conntrack,
    scope: [u8; 32],
    packet: PacketView<'_>,
    direction: Direction,
    rules: &[FirewallRule],
    authorization: Authorization,
    now: Instant,
) -> Verdict<'a> {
    if scope == [0; 32] {
        return Verdict::Deny(DenyReason::InvalidScope);
    }
    let auth_cutoff = match table.observe_policy(scope, authorization, rules, now) {
        Ok(cutoff) => cutoff,
        Err(reason) => return Verdict::Deny(reason),
    };
    let wall = authorization.wall_now;
    let Some(transport) = packet.firewall_transport() else {
        return Verdict::Deny(DenyReason::UntrackablePacket);
    };
    if rules
        .iter()
        .any(|rule| rule.context == scope && !rule.is_valid())
    {
        return Verdict::Deny(DenyReason::InvalidRules);
    }
    let (flow, segment) = Flow::from_packet(scope, direction, packet, transport);
    table.reap(now);
    let (key, entry, reason) = table.classify(flow, segment, authorization, now);
    let Some((rule, rule_cutoff)) = rules
        .iter()
        .filter(|rule| rule.matches(key))
        .filter_map(|rule| {
            let cutoff = table.rule_cutoff(rule);
            cutoff
                .is_none_or(|cutoff| now < cutoff)
                .then_some((rule, cutoff))
        })
        .min_by_key(|(rule, _)| (rule.priority, rule.effect == Effect::Allow, rule.rule))
    else {
        return Verdict::Deny(DenyReason::NoMatchingRule);
    };
    if rule.effect == Effect::Deny {
        return Verdict::Deny(DenyReason::RuleDenied);
    }
    let update = match entry {
        Some(entry) => entry.advance(segment, reason == AllowReason::Reply, now),
        None => segment.start(now),
    };
    let Some(update) = update else {
        return Verdict::Deny(DenyReason::UnexpectedPacket);
    };
    if entry.is_none() && table.is_full_for(key) {
        table.note_capacity_rejection();
        return Verdict::Deny(DenyReason::Capacity);
    }
    let wall_deadline = rule.valid_until.min(authorization.valid_until);
    let wall_deadline = entry.map_or(wall_deadline, |entry| {
        wall_deadline.min(entry.wall_deadline)
    });
    let cutoff = [
        auth_cutoff,
        rule_cutoff,
        entry.and_then(|entry| entry.policy_cutoff),
        now.checked_add(Duration::from_secs(wall_deadline - wall)),
    ]
    .into_iter()
    .flatten()
    .min();
    if let Update::Keep { deadline, .. } = update
        && cutoff.is_some_and(|cutoff| deadline.min(cutoff) <= now)
    {
        return Verdict::Deny(DenyReason::AuthorizationExpired);
    }
    Verdict::Allow {
        reason,
        change: table.pending(key, update, authorization.version, wall_deadline, cutoff),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: [u8; 32] = [7; 32];
    const FORWARD: Direction = Direction::LocalToRemote;
    const REVERSE: Direction = Direction::RemoteToLocal;
    const AUTH: Authorization = Authorization {
        wall_now: 100,
        valid_until: 1000,
        version: 1,
    };

    fn rule(protocol: u8) -> FirewallRule {
        FirewallRule {
            context: SCOPE,
            rule: [3; 16],
            priority: 10,
            init_direction: FORWARD,
            src: CidrPrefix::new("10.1.0.0".parse().unwrap(), 24).unwrap(),
            dst: CidrPrefix::new("10.2.0.0".parse().unwrap(), 24).unwrap(),
            protocol,
            src_ports: (0, 0),
            dst_ports: if protocol == 1 { (0, 0) } else { (8443, 8443) },
            icmp_type: if protocol == 1 { 8 } else { 0 },
            icmp_code: 0,
            effect: Effect::Allow,
            valid_until: u64::MAX,
        }
    }

    fn ip(protocol: u8, direction: Direction, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(20 + body.len()).unwrap().to_be_bytes());
        bytes[9] = protocol;
        let (src, dst) = if direction == FORWARD { (1, 2) } else { (2, 1) };
        bytes[12..20].copy_from_slice(&[10, src, 0, 3, 10, dst, 0, 3]);
        bytes.extend_from_slice(body);
        bytes
    }

    fn tcp(direction: Direction, flags: u8, seq: u32, ack: u32) -> Vec<u8> {
        tcp_with_payload(direction, flags, seq, ack, &[])
    }

    fn tcp_with_payload(
        direction: Direction,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![0; 20];
        let (src, dst): (u16, u16) = if direction == FORWARD {
            (30000, 8443)
        } else {
            (8443, 30000)
        };
        body[..2].copy_from_slice(&src.to_be_bytes());
        body[2..4].copy_from_slice(&dst.to_be_bytes());
        body[4..8].copy_from_slice(&seq.to_be_bytes());
        body[8..12].copy_from_slice(&ack.to_be_bytes());
        body[12] = 0x50;
        body[13] = flags;
        body.extend_from_slice(payload);
        ip(6, direction, &body)
    }

    fn udp(direction: Direction, port: u16) -> Vec<u8> {
        let mut body = [0; 8];
        let (src, dst): (u16, u16) = if direction == FORWARD {
            (port, 8443)
        } else {
            (8443, port)
        };
        body[..2].copy_from_slice(&src.to_be_bytes());
        body[2..4].copy_from_slice(&dst.to_be_bytes());
        body[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip(17, direction, &body)
    }

    fn echo(direction: Direction, id: u16, seq: u16) -> Vec<u8> {
        let mut body = [0; 8];
        body[0] = if direction == FORWARD { 8 } else { 0 };
        body[4..6].copy_from_slice(&id.to_be_bytes());
        body[6..8].copy_from_slice(&seq.to_be_bytes());
        ip(1, direction, &body)
    }

    fn packet<'a>(
        table: &'a mut Conntrack,
        bytes: &[u8],
        direction: Direction,
        rules: &[FirewallRule],
        now: Instant,
    ) -> Verdict<'a> {
        evaluate(
            table,
            SCOPE,
            PacketView::parse(bytes).unwrap(),
            direction,
            rules,
            AUTH,
            now,
        )
    }

    fn allowed(verdict: Verdict<'_>, expected: AllowReason) {
        match verdict {
            Verdict::Allow { reason, change } => {
                assert_eq!(reason, expected);
                change.commit();
            }
            Verdict::Deny(reason) => panic!("拒绝了预期应当允许的包：{reason:?}"),
        }
    }

    fn denied(verdict: Verdict<'_>, expected: DenyReason) {
        match verdict {
            Verdict::Deny(reason) => assert_eq!(reason, expected),
            Verdict::Allow { reason, .. } => panic!("允许了预期应当拒绝的包：{reason:?}"),
        }
    }

    #[test]
    fn tcp_tracks_direction_handshake_and_close() {
        let now = Instant::now();
        let rules = [rule(6)];
        let mut table = Conntrack::new(10);
        let syn = tcp(FORWARD, 2, u32::MAX, 0);
        let ack = tcp(FORWARD, 0x10, 0, 51);
        let syn_ack = tcp(REVERSE, 0x12, 50, 0);
        denied(
            packet(&mut table, &ack, FORWARD, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        denied(
            packet(&mut table, &tcp(REVERSE, 2, 50, 0), REVERSE, &rules, now),
            DenyReason::NoMatchingRule,
        );
        // 拒绝提交首包许可，随后到达的回复仍没有状态。
        assert!(matches!(
            packet(&mut table, &syn, FORWARD, &rules, now),
            Verdict::Allow { .. }
        ));
        denied(
            packet(&mut table, &syn_ack, REVERSE, &rules, now),
            DenyReason::NoMatchingRule,
        );
        allowed(
            packet(&mut table, &syn, FORWARD, &rules, now),
            AllowReason::NewFlow,
        );
        allowed(
            packet(&mut table, &syn, FORWARD, &rules, now),
            AllowReason::Initiator,
        );
        denied(
            packet(&mut table, &tcp(REVERSE, 2, 50, 0), REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        denied(
            packet(&mut table, &tcp(REVERSE, 0x12, 50, 8), REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        denied(
            packet(&mut table, &ack, FORWARD, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        allowed(
            packet(&mut table, &syn_ack, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        allowed(
            packet(&mut table, &syn_ack, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        allowed(
            packet(&mut table, &ack, FORWARD, &rules, now),
            AllowReason::Initiator,
        );
        allowed(
            packet(&mut table, &syn_ack, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        denied(
            packet(&mut table, &tcp(REVERSE, 4, 60, 0), REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        let fin = tcp(REVERSE, 0x11, 51, 0);
        allowed(
            packet(&mut table, &fin, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        allowed(
            packet(&mut table, &fin, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        allowed(
            packet(&mut table, &tcp(FORWARD, 0x11, 0, 52), FORWARD, &rules, now),
            AllowReason::Initiator,
        );
        denied(
            packet(
                &mut table,
                &tcp(REVERSE, 0x10, 52, 0),
                REVERSE,
                &rules,
                now + Duration::from_secs(30),
            ),
            DenyReason::NoMatchingRule,
        );
    }

    #[test]
    fn tcp_half_close_refreshes_only_for_data_until_second_fin() {
        let start = Instant::now();
        let rules = [rule(6)];
        let mut table = Conntrack::new(2);
        for (direction, flags, seq, ack, reason) in [
            (FORWARD, 0x02, 10, 0, AllowReason::NewFlow),
            (REVERSE, 0x12, 50, 11, AllowReason::Reply),
            (FORWARD, 0x10, 11, 51, AllowReason::Initiator),
            (FORWARD, 0x11, 11, 51, AllowReason::Initiator),
        ] {
            allowed(
                packet(
                    &mut table,
                    &tcp(direction, flags, seq, ack),
                    direction,
                    &rules,
                    start,
                ),
                reason,
            );
        }
        for (seconds, seq) in [(31, 51), (320, 52)] {
            allowed(
                packet(
                    &mut table,
                    &tcp_with_payload(REVERSE, 0x10, seq, 12, b"a"),
                    REVERSE,
                    &rules,
                    start + Duration::from_secs(seconds),
                ),
                AllowReason::Reply,
            );
        }
        let fin = tcp(REVERSE, 0x11, 53, 12);
        for seconds in [325, 354] {
            allowed(
                packet(
                    &mut table,
                    &fin,
                    REVERSE,
                    &rules,
                    start + Duration::from_secs(seconds),
                ),
                AllowReason::Reply,
            );
        }
        denied(
            packet(
                &mut table,
                &fin,
                REVERSE,
                &rules,
                start + Duration::from_secs(355),
            ),
            DenyReason::NoMatchingRule,
        );
    }

    #[test]
    fn tcp_rst_and_retransmissions_obey_state_deadlines() {
        let now = Instant::now();
        let rules = [rule(6)];
        let mut table = Conntrack::new(2);
        let syn = tcp(FORWARD, 2, 10, 0);
        let syn_ack = tcp(REVERSE, 0x12, 40, 11);
        let reset = tcp(REVERSE, 0x14, 0, 11);
        allowed(
            packet(&mut table, &syn, FORWARD, &rules, now),
            AllowReason::NewFlow,
        );
        allowed(
            packet(
                &mut table,
                &syn,
                FORWARD,
                &rules,
                now + Duration::from_secs(29),
            ),
            AllowReason::Initiator,
        );
        denied(
            packet(
                &mut table,
                &syn_ack,
                REVERSE,
                &rules,
                now + Duration::from_secs(30),
            ),
            DenyReason::NoMatchingRule,
        );
        let now = now + Duration::from_secs(30);
        allowed(
            packet(&mut table, &syn, FORWARD, &rules, now),
            AllowReason::NewFlow,
        );
        allowed(
            packet(&mut table, &reset, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        denied(
            packet(&mut table, &syn_ack, REVERSE, &rules, now),
            DenyReason::NoMatchingRule,
        );
    }

    #[test]
    fn udp_capacity_exact_reply_and_policy_revalidation() {
        let now = Instant::now();
        let mut table = Conntrack::new(1);
        let rules = [rule(17)];
        let request = udp(FORWARD, 30000);
        let reply = udp(REVERSE, 30000);
        allowed(
            packet(&mut table, &request, FORWARD, &rules, now),
            AllowReason::NewFlow,
        );
        denied(
            packet(&mut table, &udp(FORWARD, 30001), FORWARD, &rules, now),
            DenyReason::Capacity,
        );
        assert_eq!(table.capacity_rejections(), 1);
        denied(
            packet(&mut table, &udp(REVERSE, 30001), REVERSE, &rules, now),
            DenyReason::NoMatchingRule,
        );
        denied(
            packet(&mut table, &reply, REVERSE, &[], now),
            DenyReason::NoMatchingRule,
        );
        let mut deny = rule(17);
        deny.effect = Effect::Deny;
        denied(
            packet(
                &mut table,
                &reply,
                REVERSE,
                &[rules[0].clone(), deny.clone()],
                now,
            ),
            DenyReason::RuleDenied,
        );
        deny.priority += 1;
        allowed(
            packet(&mut table, &reply, REVERSE, &[deny, rules[0].clone()], now),
            AllowReason::Reply,
        );
        let mut other_rules = [rule(17)];
        other_rules[0].context = [8; 32];
        denied(
            evaluate(
                &mut table,
                other_rules[0].context,
                PacketView::parse(&reply).unwrap(),
                REVERSE,
                &other_rules,
                AUTH,
                now,
            ),
            DenyReason::NoMatchingRule,
        );
        allowed(
            packet(
                &mut table,
                &reply,
                REVERSE,
                &rules,
                now + Duration::from_secs(29),
            ),
            AllowReason::Reply,
        );
        denied(
            packet(
                &mut table,
                &reply,
                REVERSE,
                &rules,
                now + Duration::from_secs(30),
            ),
            DenyReason::NoMatchingRule,
        );
        allowed(
            packet(
                &mut table,
                &udp(FORWARD, 30001),
                FORWARD,
                &rules,
                now + Duration::from_secs(30),
            ),
            AllowReason::NewFlow,
        );
        denied(
            evaluate(
                &mut table,
                SCOPE,
                PacketView::parse(&reply).unwrap(),
                REVERSE,
                &rules,
                Authorization {
                    wall_now: AUTH.valid_until,
                    ..AUTH
                },
                now + Duration::from_secs(30),
            ),
            DenyReason::AuthorizationExpired,
        );
    }

    #[test]
    fn rule_expiry_survives_wall_clock_rollback_and_connection_reaping() {
        let start = Instant::now();
        let mut rules = [rule(17)];
        rules[0].valid_until = AUTH.wall_now + 5;
        let mut table = Conntrack::new(2);
        allowed(
            packet(&mut table, &udp(FORWARD, 30000), FORWARD, &rules, start),
            AllowReason::NewFlow,
        );
        let rollback = Authorization {
            wall_now: AUTH.wall_now - 1,
            ..AUTH
        };
        allowed(
            evaluate(
                &mut table,
                SCOPE,
                PacketView::parse(&udp(FORWARD, 30001)).unwrap(),
                FORWARD,
                &rules,
                rollback,
                start + Duration::from_secs(4),
            ),
            AllowReason::NewFlow,
        );
        let cutoff = start + Duration::from_secs(5);
        assert_eq!(table.reap(cutoff), 2);
        for port in [30000, 30002] {
            denied(
                evaluate(
                    &mut table,
                    SCOPE,
                    PacketView::parse(&udp(FORWARD, port)).unwrap(),
                    FORWARD,
                    &rules,
                    rollback,
                    cutoff,
                ),
                DenyReason::NoMatchingRule,
            );
        }
    }

    #[test]
    fn authorization_version_reclaims_only_its_scopes_slots() {
        let now = Instant::now();
        let mut table = Conntrack::new(2);
        let mut rules = [rule(17), rule(17)];
        let other_scope = [8; 32];
        rules[1].context = other_scope;
        for (scope, port) in [(SCOPE, 30000), (other_scope, 30001)] {
            allowed(
                evaluate(
                    &mut table,
                    scope,
                    PacketView::parse(&udp(FORWARD, port)).unwrap(),
                    FORWARD,
                    &rules,
                    AUTH,
                    now,
                ),
                AllowReason::NewFlow,
            );
        }
        let new_auth = Authorization {
            version: AUTH.version + 1,
            ..AUTH
        };
        denied(
            evaluate(
                &mut table,
                SCOPE,
                PacketView::parse(&udp(REVERSE, 30000)).unwrap(),
                REVERSE,
                &rules,
                new_auth,
                now,
            ),
            DenyReason::NoMatchingRule,
        );
        allowed(
            evaluate(
                &mut table,
                SCOPE,
                PacketView::parse(&udp(FORWARD, 30002)).unwrap(),
                FORWARD,
                &rules,
                new_auth,
                now,
            ),
            AllowReason::NewFlow,
        );
        allowed(
            evaluate(
                &mut table,
                other_scope,
                PacketView::parse(&udp(REVERSE, 30001)).unwrap(),
                REVERSE,
                &rules,
                AUTH,
                now,
            ),
            AllowReason::Reply,
        );
    }

    #[test]
    fn session_overlap_keeps_only_outstanding_echoes_with_their_original_deadline() {
        let now = Instant::now();
        let rules = [rule(1), rule(6)];
        let mut table = Conntrack::new(4);
        for request in [
            echo(FORWARD, 20, 1),
            echo(FORWARD, 20, 2),
            tcp(FORWARD, 2, 10, 0),
        ] {
            allowed(
                evaluate(
                    &mut table,
                    SCOPE,
                    PacketView::parse(&request).unwrap(),
                    FORWARD,
                    &rules,
                    Authorization {
                        valid_until: AUTH.wall_now + 1,
                        ..AUTH
                    },
                    now,
                ),
                AllowReason::NewFlow,
            );
        }
        let next = Authorization {
            version: AUTH.version + 1,
            ..AUTH
        };
        table.renew_echo_requests(SCOPE, AUTH.version, next.version);
        let first = echo(REVERSE, 20, 1);
        allowed(
            evaluate(
                &mut table,
                SCOPE,
                PacketView::parse(&first).unwrap(),
                REVERSE,
                &rules,
                next,
                now,
            ),
            AllowReason::Reply,
        );
        for (response, instant) in [
            (first, now),
            (tcp(REVERSE, 0x12, 20, 11), now),
            (echo(REVERSE, 20, 2), now + Duration::from_secs(1)),
        ] {
            assert!(matches!(
                evaluate(
                    &mut table,
                    SCOPE,
                    PacketView::parse(&response).unwrap(),
                    REVERSE,
                    &rules,
                    next,
                    instant
                ),
                Verdict::Deny(_)
            ));
        }
    }

    #[test]
    fn echo_matches_identifier_sequence_and_request_direction() {
        let now = Instant::now();
        let rules = [rule(1)];
        let mut table = Conntrack::new(2);
        for seq in [53, 54] {
            allowed(
                packet(&mut table, &echo(FORWARD, 20, seq), FORWARD, &rules, now),
                AllowReason::NewFlow,
            );
        }
        denied(
            packet(&mut table, &echo(REVERSE, 21, 53), REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        denied(
            packet(&mut table, &echo(REVERSE, 20, 52), REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        let mut request = echo(REVERSE, 20, 53);
        request[20] = 8;
        denied(
            packet(&mut table, &request, REVERSE, &rules, now),
            DenyReason::NoMatchingRule,
        );
        let reply = echo(REVERSE, 20, 54);
        allowed(
            packet(&mut table, &reply, REVERSE, &rules, now),
            AllowReason::Reply,
        );
        denied(
            packet(&mut table, &reply, REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
        allowed(
            packet(&mut table, &echo(REVERSE, 20, 53), REVERSE, &rules, now),
            AllowReason::Reply,
        );
        denied(
            packet(&mut table, &reply, REVERSE, &rules, now),
            DenyReason::UnexpectedPacket,
        );
    }

    #[test]
    fn conntrack_reaps_a_bounded_batch_and_caps_authorization_lifetime() {
        let now = Instant::now();
        let rules = [rule(17)];
        let mut table = Conntrack::new(100);
        for port in 1..=100 {
            allowed(
                evaluate(
                    &mut table,
                    SCOPE,
                    PacketView::parse(&udp(FORWARD, port)).unwrap(),
                    FORWARD,
                    &rules,
                    Authorization {
                        valid_until: 101,
                        ..AUTH
                    },
                    now,
                ),
                AllowReason::NewFlow,
            );
        }
        assert_eq!(table.reap(now + Duration::from_secs(1)), 32);
        assert_eq!(table.reap(now + Duration::from_secs(1)), 32);
        assert_eq!(table.reap(now + Duration::from_secs(1)), 32);
        assert_eq!(table.reap(now + Duration::from_secs(1)), 4);
    }
}
