//! 组播与广播的治理、成员和逐包授权；任何缺失的事实均拒绝。
use crate::{ManagementView, Node};
use bee_core::{
    NodeId, SessionScope,
    conntrack::Conntrack,
    firewall::{self, Authorization, Direction, RuleSet, Verdict},
    management::Access,
    multicast::{
        authorization::{DEFAULT_VIRTUAL_DOMAIN, MulticastRole, grant_resource},
        membership::is_business_multicast_group,
    },
    packet::PacketView,
};
use bee_path::runtime::SessionKey;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::atomic::Ordering,
    time::Instant,
};

impl Node {
    /// 只接受当前地址域中成员地址池的定向广播，以及有限广播地址。
    pub(crate) fn mc_valid_broadcast(&self, addr: Ipv4Addr) -> bool {
        if addr == Ipv4Addr::BROADCAST {
            return true;
        }
        // 启动时地址仍可能处于观察期；实际收发必须另行通过 mc_allowed。
        let Some(view) = self.access_gate.management_view.as_ref() else {
            return false;
        };
        view.state.iter_pools().any(|pool| {
            if pool.realm != view.addresses.realm()
                || pool.kind != bee_core::management::PoolKind::Member
                || pool.prefix_len > 30
            {
                return false;
            }
            let IpAddr::V4(network) = pool.address else {
                return false;
            };
            let mask = if pool.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - pool.prefix_len)
            };
            u32::from(addr) == (u32::from(network) | !mask)
        })
    }

    // 必须同时核对治理视图、签名身份和实时成员票据，不能由缓存的 Trust 推导租期。
    fn mc_member(&self, view: &ManagementView, node: NodeId, now: u64) -> Option<(bool, bool)> {
        let trust = self.trust.member(&node).ok()?;
        let enrollment = self.enrollment.as_ref()?;
        let now = now.max(enrollment.current_now());
        self.check_member_lease(node, now, false).ok()?;
        let wall = view.wall_at(Some(now));
        let lease = enrollment.members.get(&node, wall, now).ok()?;
        let member = view.state.member(&node, wall)?;
        Some((
            trust.data && lease.data && member.data,
            trust.relay && lease.relay && member.relay,
        ))
    }

    fn mc_view(&self) -> Option<&ManagementView> {
        self.check_management_available().ok()?;
        let view = self.access_gate.management_view.as_ref()?;
        view.active().then_some(view)
    }

    fn mc_now(&self, now: u64) -> u64 {
        self.enrollment
            .as_ref()
            .map_or(now, |enrollment| now.max(enrollment.current_now()))
    }

    fn mc_granted(
        &self,
        view: &ManagementView,
        key: &SessionKey,
        subject: NodeId,
        role: MulticastRole,
        wall: u64,
    ) -> bool {
        let group = grant_resource(role, key.domain, key.group, None);
        let source = grant_resource(role, key.domain, key.group, Some(key.source));
        if self
            .access_gate
            .pending_acl
            .is_some_and(|(node, resource)| {
                node == subject && (resource == group || resource == source)
            })
        {
            return false;
        }
        let group = view.state.acl(&subject, &group, wall);
        let source = view.state.acl(&subject, &source, wall);
        group != Access::Deny
            && source != Access::Deny
            && (group == Access::Allow || source == Access::Allow)
    }

    /// 仅检查当前节点能够证明的事实；远端节点还须执行自己的本机选择和订阅检查。
    pub(crate) fn mc_allowed(
        &self,
        config: &super::Config,
        key: &SessionKey,
        subject: NodeId,
        role: MulticastRole,
        now: u64,
    ) -> bool {
        let Some(view) = self.mc_view() else {
            return false;
        };
        let now = self.mc_now(now);
        if key.network != self.trust.network
            || key.network == [0; 6]
            || key.domain != DEFAULT_VIRTUAL_DOMAIN
            || key.publisher == [0; 32]
            || key.instance == [0; 16]
            || key.protocol != 17
            || key.flow_tag == 0
            || key.flow_tag > u32::from(u16::MAX)
            || key.source.is_ipv4() != key.group.is_ipv4()
        {
            return false;
        }
        let source_valid = match key.source {
            IpAddr::V4(source) => {
                !source.is_unspecified() && !source.is_multicast() && !source.is_broadcast()
            }
            IpAddr::V6(source) => !source.is_unspecified() && !source.is_multicast(),
        };
        if !source_valid {
            return false;
        }
        let multicast = is_business_multicast_group(key.group);
        if !multicast {
            let IpAddr::V4(group) = key.group else {
                return false;
            };
            if !config.broadcast.contains(&group)
                || !self.mc_valid_broadcast(group)
                || role == MulticastRole::Relay
            {
                return false;
            }
        }
        if subject == self.id() && multicast && !config.local.allows(role, key.group) {
            return false;
        }
        if self.mc_member(view, self.id(), now).is_none() {
            return false;
        }
        let Some((publisher_data, _)) = self.mc_member(view, key.publisher, now) else {
            return false;
        };
        let Some((subject_data, subject_relay)) = self.mc_member(view, subject, now) else {
            return false;
        };
        if !publisher_data
            || (role != MulticastRole::Relay && !subject_data)
            || (role == MulticastRole::Relay && !subject_relay)
            || (role == MulticastRole::Publish && subject != key.publisher)
        {
            return false;
        }
        let wall = view.wall_at(Some(now));
        if view
            .addresses
            .member_owner_at(key.source, &view.state, wall)
            != Some(key.publisher)
        {
            return false;
        }
        if role == MulticastRole::Subscribe
            && subject != key.publisher
            && self
                .access_gate
                .check_node_acl(view, key.publisher, subject, wall)
                .is_err()
        {
            return false;
        }
        self.mc_granted(view, key, subject, role, wall)
    }

    /// 签名控制和邻接的成员权限；实际邻接、承载地址及路径由调用方另行核验。
    pub(crate) fn mc_peer_allowed(&self, peer: NodeId, now: u64) -> bool {
        let Some(view) = self.mc_view() else {
            return false;
        };
        peer != self.id()
            && self.mc_member(view, self.id(), now).is_some()
            && self.mc_member(view, peer, now).is_some()
    }

    /// 发布者与接收端分别使用原始 IP 包复查地址、节点 ACL、包 ACL 和同网防火墙。
    pub(crate) fn mc_packet_allowed(
        &self,
        key: &SessionKey,
        receiver: NodeId,
        packet: &[u8],
        now: u64,
    ) -> bool {
        let Some(view) = self.mc_view() else {
            return false;
        };
        let now = self.mc_now(now);
        let local = self.id();
        if key.network != self.trust.network
            || key.domain != DEFAULT_VIRTUAL_DOMAIN
            || key.protocol != 17
            || receiver == key.publisher
            || (local != key.publisher && local != receiver)
        {
            return false;
        }
        let Ok(ip) = PacketView::parse(packet) else {
            return false;
        };
        let Ok(udp) = ip.tun_transport() else {
            return false;
        };
        if ip.source() != key.source
            || ip.destination() != key.group
            || ip.protocol() != 17
            || packet[if key.source.is_ipv4() { 8 } else { 7 }] == 0
            || udp
                .ports()
                .is_none_or(|(_, dst)| u32::from(dst) != key.flow_tag)
        {
            return false;
        }
        if !self
            .mc_member(view, key.publisher, now)
            .is_some_and(|(data, _)| data)
            || !self
                .mc_member(view, receiver, now)
                .is_some_and(|(data, _)| data)
        {
            return false;
        }
        let wall = view.wall_at(Some(now));
        if view
            .addresses
            .member_owner_at(key.source, &view.state, wall)
            != Some(key.publisher)
            || view
                .address_for(receiver, key.source.is_ipv6(), wall)
                .is_none()
            || self
                .access_gate
                .check_node_acl(view, key.publisher, receiver, wall)
                .is_err()
        {
            return false;
        }
        let outgoing = local == key.publisher;
        let peer = if outgoing { receiver } else { key.publisher };
        if self
            .check_packet_acl(peer, outgoing, packet, Some(now))
            .is_err()
        {
            return false;
        }
        let scope = SessionScope::Member(self.trust.network).bytes();
        if self.pending_firewall(&scope).is_some() {
            return false;
        }
        if !view.state.has_firewall_rules(&scope) {
            return true;
        }
        // 每个数据报均作为发起包重新核验，不创建可供其他流复用的回包权限。
        let rules: RuleSet = view
            .state
            .configured_firewall_rules(&scope)
            .into_iter()
            .map(|(rule, _)| rule)
            .collect();
        let mut table = Conntrack::new(1);
        let authorization = Authorization {
            wall_now: wall,
            version: view.version.load(Ordering::Acquire),
            valid_until: u64::MAX,
            dynamic_lease: None,
        };
        let direction = if outgoing {
            Direction::LocalToRemote
        } else {
            Direction::RemoteToLocal
        };
        let allowed = matches!(
            firewall::evaluate_member(
                &mut table,
                scope,
                ip,
                direction,
                &rules,
                authorization,
                Instant::now(),
            ),
            Verdict::Allow { .. }
        );
        allowed
    }
}
