//! 同网有状态规则只在通信端点执行。中继不解密，也不以自己的权限替代发起方。
use super::{Node, Received};
use bee_core::{
    NodeId, PathId, Result, RpcFailure, SessionScope,
    conntrack::{Conntrack, MAX_ENTRIES},
    firewall::{self, Authorization, DenyReason, Direction, RuleSet, Verdict},
    management::{CommitId, GovernanceError},
    packet::PacketView,
};
use std::{sync::atomic::Ordering, time::Instant};

pub(super) struct Policy {
    head: CommitId,
    version: u64,
    rules: RuleSet,
    table: Conntrack,
}

/// 仅存于本机 TCP 发送队列。同一 IP 包的各片共享一次最终提交。
#[derive(Debug)]
pub(crate) struct QueuedPacket {
    pub(super) path: PathId,
    pub(super) route: bee_path::Outbound,
    pub(super) bytes: Box<[u8]>,
}

impl QueuedPacket {
    pub(crate) fn retained_bytes(&self) -> usize {
        self.bytes.len()
    }
}

fn failure(reason: DenyReason) -> RpcFailure {
    match reason {
        DenyReason::InvalidScope => RpcFailure::MemberFirewallInvalidScope,
        DenyReason::AuthorizationExpired => RpcFailure::MemberFirewallAuthorizationExpired,
        DenyReason::UntrackablePacket | DenyReason::UnexpectedPacket => {
            RpcFailure::MemberFirewallInvalidPacket
        }
        DenyReason::InvalidRules => RpcFailure::MemberFirewallInvalidRules,
        DenyReason::RuleDenied | DenyReason::NoMatchingRule => {
            RpcFailure::MemberFirewallPolicyDenied
        }
        DenyReason::Capacity => RpcFailure::MemberFirewallCapacity,
    }
}

impl Node {
    pub(crate) fn member_firewall_configured(&self) -> bool {
        let context = SessionScope::Member(self.trust.network).bytes();
        #[cfg(target_os = "linux")]
        if self.pending_firewall(&context).is_some() {
            return true;
        }
        self.access_gate
            .management_view
            .as_ref()
            .is_some_and(|view| view.state.has_firewall_rules(&context))
    }

    /// 先前的地址归属检查已确认这是合法的本网、跨网或 LAN 包。后两类由各自的转发策略处理。
    pub(super) fn member_packet(
        &self,
        peer: NodeId,
        outgoing: bool,
        bytes: &[u8],
        now: Option<u64>,
    ) -> Result<bool> {
        if self.access_gate.management_view.is_none() {
            return Ok(false);
        }
        match self
            .access_gate
            .check_management_packet(self.id(), peer, outgoing, bytes, now)
        {
            Ok(()) => Ok(true),
            Err(bee_core::Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied)) => {
                self.check_management_packet(peer, outgoing, bytes, now)?;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// 操作返回 true 表示已经投送。预检、排队和失败都不能给对端创建回包权限。
    pub(super) fn member_transfer(
        &mut self,
        bytes: &[u8],
        direction: Direction,
        now: Option<u64>,
        deliver: impl FnOnce(&mut Node) -> Result<bool>,
    ) -> Result<()> {
        let scope = SessionScope::Member(self.trust.network).bytes();
        #[cfg(target_os = "linux")]
        if self.pending_firewall(&scope).is_some() {
            return Err(GovernanceError::ViewUnavailable.into());
        }
        let Some(view) = self.access_gate.management_view.as_ref() else {
            return deliver(self).map(drop);
        };
        if !view.active() {
            return Err(GovernanceError::ViewUnavailable.into());
        }
        if !view.state.has_firewall_rules(&scope) {
            self.member_firewall = None;
            return deliver(self).map(drop);
        }
        let packet = PacketView::parse(bytes)?;
        let head = view.state.head().1;
        let version = view.version.load(Ordering::Acquire);
        let auth = Authorization {
            wall_now: view.wall_at(now),
            version,
            valid_until: u64::MAX,
            dynamic_lease: None,
        };
        // 任何治理或地址版本变化都不能沿用旧地址持有人的会话。
        let mut policy = self
            .member_firewall
            .take()
            .filter(|p| p.head == head && p.version == version)
            .unwrap_or_else(|| {
                Box::new(Policy {
                    head,
                    version,
                    rules: view
                        .state
                        .configured_firewall_rules(&scope)
                        .into_iter()
                        .map(|(rule, _)| rule)
                        .collect(),
                    table: Conntrack::new(MAX_ENTRIES),
                })
            });
        let result = match firewall::evaluate_member(
            &mut policy.table,
            scope,
            packet,
            direction,
            &policy.rules,
            auth,
            Instant::now(),
        ) {
            Verdict::Deny(reason) => Err(failure(reason).into()),
            Verdict::Allow { change, .. } => deliver(self).map(|delivered| {
                if delivered {
                    change.commit();
                }
            }),
        };
        self.member_firewall = Some(policy);
        result
    }

    pub(crate) fn deliver_member_ip(
        &mut self,
        packet: &Received,
        now: Option<u64>,
        write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if !self.member_firewall_configured()
            || !self.member_packet(packet.peer, false, &packet.packet, now)?
        {
            return write();
        }
        self.member_transfer(&packet.packet, Direction::RemoteToLocal, now, |_| {
            write().map(|()| true)
        })
    }

    pub(super) fn queued_member_write(
        &mut self,
        queued: &QueuedPacket,
        complete: bool,
        now: u64,
    ) -> Result<()> {
        let peer = queued.route.peer;
        let path = &self.path_runtime.paths;
        let current = path.route(queued.path, now / 1000)?;
        if current.peer != peer
            || current.generation != queued.route.generation
            || current.epoch != queued.route.epoch
            || current.next != queued.route.next
        {
            return Err(RpcFailure::MemberFirewallAuthorizationExpired.into());
        }
        self.check_management_hops(
            path.hops(queued.path)
                .ok_or(RpcFailure::MemberFirewallAuthorizationExpired)?,
            now,
        )?;
        #[cfg(any(target_os = "linux", windows))]
        self.check_member_lease(peer, now, true)?;
        self.check_management_access(peer, true, Some(now))?;
        self.access_gate.check_management_packet(
            self.id(),
            peer,
            true,
            &queued.bytes,
            Some(now),
        )?;
        self.check_packet_acl(peer, true, &queued.bytes, Some(now))?;
        self.member_transfer(&queued.bytes, Direction::LocalToRemote, Some(now), |_| {
            Ok(complete)
        })
    }
}
