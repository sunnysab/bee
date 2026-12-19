//! 只有曾经可用的发现成员失去最后一条路径，才提前查询。冷启动沿用常规周期。
use super::{Command, HINT_ATTEMPTS, LOOKUP_PERIOD_MS, RETRY_MS};
use crate::Node;
use bee_core::NodeId;
use std::{
    collections::BTreeMap,
    net::{SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
};

const LOOKUP_OFFSETS_MS: [u64; 4] = [0, 5_000, 20_000, 50_000];

struct Neighbor {
    last_udp: Option<SocketAddrV4>,
    lost_at: Option<u64>,
    next: usize,
}

#[derive(Default)]
pub(super) struct Recovery {
    neighbors: BTreeMap<NodeId, Neighbor>,
    next_allowed: u64,
    pub(super) requested: Arc<AtomicBool>,
}

impl Recovery {
    pub(super) fn clear(&mut self) {
        self.neighbors.clear();
        self.requested.store(false, Ordering::Release);
    }

    pub(super) fn log_dial(&self, peer: NodeId, remote: SocketAddrV4, now: u64, result: &str) {
        if let Some(start) = self.neighbors.get(&peer).and_then(|n| n.lost_at) {
            crate::service::output::emit_level("info", || {
                serde_json::json!({
                    "event":"discovery_recovery_dial", "source":"dht", "result":result,
                    "peer":crate::management_rpc::hex(&peer), "remote":remote,
                    "elapsed_ms":now.saturating_sub(start)
                })
            });
        }
    }

    // 只有刚丢失的、实际认证过的 UDP 端点能再试一次。仍须出现在有效查询结果中，
    // 仍消耗普通拨号预算；第四次也计入原记录，重复公告和反复断线不返还额度。
    pub(super) fn limit(&self, peer: &NodeId, address: SocketAddrV4, now: u64) -> u8 {
        let recent = self.neighbors.get(peer).is_some_and(|neighbor| {
            neighbor.last_udp == Some(address)
                && neighbor
                    .lost_at
                    .is_some_and(|at| now.saturating_sub(at) < LOOKUP_PERIOD_MS)
        });
        HINT_ATTEMPTS + u8::from(recent)
    }

    pub(super) fn observe(
        &mut self,
        node: &Node,
        seeds: &[NodeId],
        control: &SyncSender<Command>,
        now: u64,
    ) {
        self.neighbors.retain(|peer, _| seeds.contains(peer));
        let mut recovering = false;
        let mut due = false;
        for &peer in seeds {
            if node.neighbor_epoch(peer).is_some()
                && let Ok(endpoint) = node.ready_endpoint(peer, now, None)
            {
                let neighbor = self.neighbors.entry(peer).or_insert(Neighbor {
                    last_udp: None,
                    lost_at: None,
                    next: 0,
                });
                neighbor.last_udp = match endpoint.address {
                    SocketAddr::V4(address) if !endpoint.tcp => Some(address),
                    _ => None,
                };
                if let Some(start) = neighbor.lost_at.take() {
                    crate::service::output::emit_level("info", || {
                        serde_json::json!({
                            "event":"discovery_neighbor_recovered",
                            "peer":crate::management_rpc::hex(&peer),
                            "remote":endpoint.address,
                            "elapsed_ms":now.saturating_sub(start)
                        })
                    });
                }
                continue;
            }
            let Some(neighbor) = self.neighbors.get_mut(&peer) else {
                continue;
            };
            let start = *neighbor.lost_at.get_or_insert_with(|| {
                neighbor.next = 0;
                crate::service::output::emit_level("warn", || {
                    serde_json::json!({
                        "event":"discovery_neighbor_lost",
                        "peer":crate::management_rpc::hex(&peer),
                        "previous_udp":neighbor.last_udp
                    })
                });
                now
            });
            recovering = true;
            if now >= self.next_allowed {
                let elapsed = now.saturating_sub(start);
                let passed = LOOKUP_OFFSETS_MS.partition_point(|offset| *offset <= elapsed);
                if passed > neighbor.next {
                    neighbor.next = passed;
                    due |= elapsed < LOOKUP_PERIOD_MS;
                }
            }
        }
        if !recovering {
            self.requested.store(false, Ordering::Release);
        } else if due && !self.requested.swap(true, Ordering::AcqRel) {
            self.next_allowed = now.saturating_add(RETRY_MS);
            // 队列已满时工作线程已有唤醒消息，不阻塞节点轮询。
            let _ = control.try_send(Command::Wake);
        }
    }
}
