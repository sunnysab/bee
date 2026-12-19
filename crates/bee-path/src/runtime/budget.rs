//! 中继与出口字节速率预算。
//!
//! 预算按节点容量和 `(会话, 计划代次, 节点)` 预留记录两层管理。预留是
//! 全有或全无：一份计划里任一节点放不下，整份计划都不占用容量。释放、
//! 节点失效和到期都只收紧不放宽；容量下调不得使已有预留超额。

use super::SessionKey;
use bee_core::NodeId;
use std::collections::BTreeMap;

/// 可配置容量的节点数上限。
pub const MAX_NODES: usize = 256;
/// 全部会话合计的预留记录上限。
pub const MAX_RESERVATIONS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NodeCapacity {
    egress_bps: u64,
    relay_bps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReservationKey {
    session: SessionKey,
    version: u64,
    node: NodeId,
}

#[derive(Clone, Copy, Debug)]
struct Reservation {
    egress_bps: u64,
    relay_bps: u64,
    expires_at_ms: u64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BudgetError {
    #[error("unknown budget node")]
    UnknownNode,
    #[error("node capacity limit reached")]
    NodeLimit,
    #[error("reservation limit reached")]
    ReservationLimit,
    #[error("egress budget exceeded on node")]
    EgressExceeded,
    #[error("relay budget exceeded on node")]
    RelayExceeded,
    #[error("capacity cannot shrink below live reservations")]
    CapacityShrink,
    #[error("reservation must request positive bandwidth")]
    ZeroReservation,
    #[error("lease must be positive")]
    ZeroLease,
    #[error("plan version must be positive")]
    ZeroVersion,
}

impl BudgetError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownNode => "MC_BUDGET_UNKNOWN_NODE",
            Self::NodeLimit => "MC_BUDGET_NODE_LIMIT",
            Self::ReservationLimit => "MC_BUDGET_RESERVATION_LIMIT",
            Self::EgressExceeded => "MC_BUDGET_EGRESS_EXCEEDED",
            Self::RelayExceeded => "MC_BUDGET_RELAY_EXCEEDED",
            Self::CapacityShrink => "MC_BUDGET_CAPACITY_SHRINK",
            Self::ZeroReservation => "MC_BUDGET_ZERO_RESERVATION",
            Self::ZeroLease => "MC_BUDGET_ZERO_LEASE",
            Self::ZeroVersion => "MC_BUDGET_ZERO_VERSION",
        }
    }
}

pub struct RelayBudget {
    capacity: BTreeMap<NodeId, NodeCapacity>,
    reservations: BTreeMap<ReservationKey, Reservation>,
}

impl RelayBudget {
    pub fn new() -> Self {
        Self {
            capacity: BTreeMap::new(),
            reservations: BTreeMap::new(),
        }
    }

    /// 配置或更新节点容量。下调后的容量仍须容纳该节点当前全部有效预留。
    pub fn set_capacity(
        &mut self,
        node: NodeId,
        egress_bps: u64,
        relay_bps: u64,
        now_ms: u64,
    ) -> Result<(), BudgetError> {
        if !self.capacity.contains_key(&node) && self.capacity.len() >= MAX_NODES {
            return Err(BudgetError::NodeLimit);
        }
        let (egress, relay) = self.reserved(node, now_ms);
        if egress_bps < egress || relay_bps < relay {
            return Err(BudgetError::CapacityShrink);
        }
        self.capacity.insert(
            node,
            NodeCapacity {
                egress_bps,
                relay_bps,
            },
        );
        Ok(())
    }

    /// 为一份计划全有或全无地预留容量。同一 `(会话, 代次)` 的重复预留
    /// 按替换处理，先扣除旧记录再检查，保证幂等重试不重复占容量。
    pub fn reserve_plan(
        &mut self,
        session: &SessionKey,
        version: u64,
        reservations: &[(NodeId, u64, u64)],
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<(), BudgetError> {
        if version == 0 {
            return Err(BudgetError::ZeroVersion);
        }
        if lease_ms == 0 {
            return Err(BudgetError::ZeroLease);
        }
        if reservations.is_empty() {
            return Err(BudgetError::ZeroReservation);
        }
        let expires_at_ms = now_ms.saturating_add(lease_ms);
        // 先汇总本次请求，重复节点直接拒绝，避免隐式合并掩盖调用方错误。
        let mut requested: BTreeMap<NodeId, (u64, u64)> = BTreeMap::new();
        for &(node, egress, relay) in reservations {
            if egress == 0 && relay == 0 {
                return Err(BudgetError::ZeroReservation);
            }
            if requested.insert(node, (egress, relay)).is_some() {
                return Err(BudgetError::ZeroReservation);
            }
        }
        let replacing: Vec<ReservationKey> = self
            .reservations
            .range(
                ReservationKey {
                    session: *session,
                    version,
                    node: [0; 32],
                }..=ReservationKey {
                    session: *session,
                    version,
                    node: [0xff; 32],
                },
            )
            .map(|(key, _)| *key)
            .collect();
        let new_count = self.reservations.len() - replacing.len() + requested.len();
        if new_count > MAX_RESERVATIONS {
            return Err(BudgetError::ReservationLimit);
        }
        for (&node, &(egress, relay)) in &requested {
            let capacity = self.capacity.get(&node).ok_or(BudgetError::UnknownNode)?;
            let (used_egress, used_relay) = self.reserved_except(node, &replacing, now_ms);
            if used_egress.saturating_add(egress) > capacity.egress_bps {
                return Err(BudgetError::EgressExceeded);
            }
            if used_relay.saturating_add(relay) > capacity.relay_bps {
                return Err(BudgetError::RelayExceeded);
            }
        }
        for key in replacing {
            self.reservations.remove(&key);
        }
        for (&node, &(egress, relay)) in &requested {
            self.reservations.insert(
                ReservationKey {
                    session: *session,
                    version,
                    node,
                },
                Reservation {
                    egress_bps: egress,
                    relay_bps: relay,
                    expires_at_ms,
                },
            );
        }
        Ok(())
    }

    /// 释放一份计划的全部预留。
    pub fn release_plan(&mut self, session: &SessionKey, version: u64) {
        self.reservations
            .retain(|key, _| !(key.session == *session && key.version == version));
    }

    /// 节点失效：移除该节点在所有会话中的预留。
    pub fn invalidate_node(&mut self, node: NodeId, _now_ms: u64) {
        self.reservations.retain(|key, _| key.node != node);
    }

    /// 当前有效预留合计。
    pub fn reserved(&self, node: NodeId, now_ms: u64) -> (u64, u64) {
        self.reserved_except(node, &[], now_ms)
    }

    fn reserved_except(&self, node: NodeId, exclude: &[ReservationKey], now_ms: u64) -> (u64, u64) {
        let mut egress = 0u64;
        let mut relay = 0u64;
        for (key, reservation) in &self.reservations {
            if key.node != node || reservation.expires_at_ms <= now_ms {
                continue;
            }
            if exclude.contains(key) {
                continue;
            }
            egress = egress.saturating_add(reservation.egress_bps);
            relay = relay.saturating_add(reservation.relay_bps);
        }
        (egress, relay)
    }

    /// 到期清理。
    pub fn tick(&mut self, now_ms: u64) {
        self.reservations
            .retain(|_, reservation| reservation.expires_at_ms > now_ms);
    }
}

impl Default for RelayBudget {
    fn default() -> Self {
        Self::new()
    }
}
