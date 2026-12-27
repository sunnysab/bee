//! 单族丢失只触发该族修复；失去最后一条路径才启用紧急恢复序列。
use super::{Command, HINT_ATTEMPTS, LOOKUP_PERIOD_MS, RETRY_MS};
use crate::Node;
use bee_core::NodeId;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
};

const LOOKUP_OFFSETS_MS: [u64; 4] = [0, 5_000, 20_000, 50_000];

struct Neighbor {
    last_udp: Option<SocketAddr>,
    live: [bool; 2],
    lost_at: Option<u64>,
    next: usize,
}

#[derive(Default)]
pub(super) struct Recovery {
    neighbors: BTreeMap<NodeId, Neighbor>,
    next_allowed: u64,
    repair_at: u64,
    pub(super) requested: [Arc<AtomicBool>; 2],
}

impl Recovery {
    pub(super) fn clear(&mut self) {
        self.neighbors.clear();
        for requested in &self.requested {
            requested.store(false, Ordering::Release);
        }
    }

    pub(super) fn log_dial(&self, peer: NodeId, remote: SocketAddr, now: u64, result: &str) {
        if let Some(start) = self.neighbors.get(&peer).and_then(|n| n.lost_at) {
            crate::service::output::emit_level("info", || crate::service::NodeEvent::DiscoveryRecoveryDial {
                source: "dht",
                result: result.to_owned(),
                peer: crate::management_rpc::hex(&peer),
                remote,
                elapsed_ms: now.saturating_sub(start),
            });
        }
    }

    // 只有刚丢失的、实际认证过的 UDP 端点能再试一次。仍须出现在有效查询结果中，
    // 仍消耗普通拨号预算；第四次也计入原记录，重复公告和反复断线不返还额度。
    pub(super) fn limit(&self, peer: &NodeId, address: SocketAddr, now: u64) -> u8 {
        let recent = self.neighbors.get(peer).is_some_and(|neighbor| {
            neighbor.last_udp == Some(address)
                && neighbor
                    .lost_at
                    .is_some_and(|at| now.saturating_sub(at) < LOOKUP_PERIOD_MS)
        });
        HINT_ATTEMPTS + u8::from(recent)
    }

    pub(super) fn observe(&mut self, node: &Node, seeds: &[NodeId], controls: [&SyncSender<Command>; 2], now: u64) {
        self.neighbors.retain(|peer, _| seeds.contains(peer));
        let mut recovering = false;
        let mut due = false;
        let mut repair = [false; 2];
        for &peer in seeds {
            if node.neighbor_epoch(peer).is_some()
                && let Ok(endpoint) = node.ready_endpoint(peer, now, None)
            {
                let neighbor = self.neighbors.entry(peer).or_insert(Neighbor {
                    last_udp: None,
                    live: [false; 2],
                    lost_at: None,
                    next: 0,
                });
                let mut live = [false; 2];
                for (path, _) in node.ready_transports(peer, now) {
                    if !path.tcp {
                        live[usize::from(path.address.is_ipv6())] = true;
                    }
                }
                for (i, was_live) in neighbor.live.iter().enumerate() {
                    repair[i] |= *was_live && !live[i];
                }
                neighbor.live = live;
                neighbor.last_udp = (!endpoint.tcp).then_some(endpoint.address);
                if let Some(start) = neighbor.lost_at.take() {
                    crate::service::output::emit_level("info", || {
                        crate::service::NodeEvent::DiscoveryNeighborRecovered {
                            peer: crate::management_rpc::hex(&peer),
                            remote: endpoint.address,
                            elapsed_ms: now.saturating_sub(start),
                        }
                    });
                }
                continue;
            }
            let Some(neighbor) = self.neighbors.get_mut(&peer) else {
                continue;
            };
            let start = *neighbor.lost_at.get_or_insert_with(|| {
                neighbor.next = 0;
                crate::service::output::emit_level("warn", || crate::service::NodeEvent::DiscoveryNeighborLost {
                    peer: crate::management_rpc::hex(&peer),
                    previous_udp: neighbor.last_udp,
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
        if due {
            self.next_allowed = now.saturating_add(RETRY_MS);
        }
        let repairing = now >= self.repair_at && repair.contains(&true);
        if repairing {
            self.repair_at = now.saturating_add(RETRY_MS);
        }
        for (index, control) in controls.into_iter().enumerate() {
            let request = &self.requested[index];
            if due || repairing && repair[index] {
                if !request.swap(true, Ordering::AcqRel) {
                    let _ = control.try_send(Command::Wake);
                }
            } else if !recovering && !repair[index] && now >= self.repair_at {
                request.store(false, Ordering::Release);
            }
        }
    }
}
