//! Bounded, byte-weighted multicast tree selection and per-branch feedback.
use bee_core::NodeId;

const MAX_TREES: usize = 16;
const MAX_PEERS: usize = 64;
const FEEDBACK_TIMEOUT_MS: u64 = 3_000;
const CONGESTED_QUEUE_MS: u32 = 100;
const RECOVERY_STEP_DIVISOR: u64 = 10;
const VIRTUAL_SCALE: u128 = 1_000_000_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SchedulerError {
    #[error("a scheduler needs between one and sixteen nonzero tree rates")]
    InvalidRates,
}

struct PeerFeedback {
    peer: NodeId,
    rate: u64,
    last_feedback: u64,
    offered_at_feedback: u128,
}

struct Tree {
    limit: u64,
    rate: u64,
    finish: u128,
    offered: u128,
    peers: Vec<PeerFeedback>,
    overflowed: bool,
}

/// Tree weights are configured rates in bits per second. Times are monotonic milliseconds.
/// Each feedback sample describes bytes delivered and packets lost since that peer's
/// preceding sample, not cumulative counters. Every required branch must report; a
/// previously reporting branch that becomes stale disables its tree until it recovers.
pub struct Scheduler {
    trees: Vec<Tree>,
    last_time: u64,
}

impl Scheduler {
    pub fn new(rates: &[u64], now: u64) -> Result<Self, SchedulerError> {
        if rates.is_empty() || rates.len() > MAX_TREES || rates.contains(&0) {
            return Err(SchedulerError::InvalidRates);
        }
        Ok(Self {
            trees: rates
                .iter()
                .map(|&limit| Tree {
                    limit,
                    rate: limit,
                    finish: 0,
                    offered: 0,
                    peers: Vec::new(),
                    overflowed: false,
                })
                .collect(),
            last_time: now,
        })
    }

    /// Select one eligible tree for the whole datagram; its fragments follow that tree.
    /// A zero-length datagram or a backwards timestamp is not scheduled.
    pub fn select(&mut self, bytes: usize, eligible: u16, now: u64) -> Option<u8> {
        if now < self.last_time || bytes == 0 {
            return None;
        }
        self.last_time = now;
        for tree in &mut self.trees {
            tree.rate = if tree.overflowed
                || tree
                    .peers
                    .iter()
                    .any(|p| now.saturating_sub(p.last_feedback) >= FEEDBACK_TIMEOUT_MS)
            {
                0
            } else {
                tree.peers
                    .iter()
                    .fold(tree.limit, |rate, p| rate.min(p.rate))
            };
        }
        let index = self
            .trees
            .iter()
            .enumerate()
            .filter(|(i, tree)| eligible & (1u16 << i) != 0 && tree.rate != 0)
            .min_by_key(|(i, tree)| (tree.finish, *i))
            .map(|(i, _)| i)?;
        // A temporarily ineligible tree does not accumulate unlimited credit.
        let virtual_now = self.trees[index].finish;
        for (i, tree) in self.trees.iter_mut().enumerate() {
            if eligible & (1u16 << i) == 0 || tree.rate == 0 {
                tree.finish = tree.finish.max(virtual_now);
            }
        }
        let tree = &mut self.trees[index];
        let cost = (bytes as u128)
            .saturating_mul(VIRTUAL_SCALE)
            .div_ceil(u128::from(tree.rate))
            .max(1);
        tree.finish = tree.finish.saturating_add(cost);
        // 选树在源端限速之前，这里统计业务请求量，不是实际上线字节。
        tree.offered = tree.offered.saturating_add(bytes as u128);
        // Rebase virtual time to prevent overflow without changing ordering.
        let min = self.trees.iter().map(|tree| tree.finish).min().unwrap_or(0);
        if min != 0 {
            for tree in &mut self.trees {
                tree.finish -= min;
            }
        }
        Some(index as u8)
    }

    /// Record a branch interval. Missing feedback is never treated as a success.
    /// 拥塞时立即降速；仅在发送需求超过限额且接收分支交付稳定时恢复。
    pub fn feedback(
        &mut self,
        tree: u8,
        peer: NodeId,
        delivered_bytes: u64,
        lost_packets: u32,
        queue_ms: u32,
        now: u64,
    ) {
        if now < self.last_time {
            return;
        }
        self.last_time = now;
        let Some(tree) = self.trees.get_mut(usize::from(tree)) else {
            return;
        };
        let index = match tree.peers.iter().position(|p| p.peer == peer) {
            Some(index) => index,
            None if tree.peers.len() < MAX_PEERS => {
                tree.peers.push(PeerFeedback {
                    peer,
                    rate: tree.limit,
                    last_feedback: now,
                    offered_at_feedback: tree.offered,
                });
                tree.peers.len() - 1
            }
            None => {
                // Ignoring a branch would conceal its bottleneck.
                tree.overflowed = true;
                tree.rate = 0;
                return;
            }
        };
        let branch = &mut tree.peers[index];
        let elapsed = now.saturating_sub(branch.last_feedback);
        if elapsed >= FEEDBACK_TIMEOUT_MS && delivered_bytes == 0 {
            tree.rate = 0;
            return;
        }
        let offered = tree.offered.saturating_sub(branch.offered_at_feedback);
        let allowance = u128::from(branch.rate) * u128::from(elapsed);
        if lost_packets != 0 || queue_ms >= CONGESTED_QUEUE_MS {
            branch.rate = (branch.rate / 2).max(1);
        } else if (1..FEEDBACK_TIMEOUT_MS).contains(&elapsed)
            && offered.saturating_mul(8_000) > allowance
            && u128::from(delivered_bytes) * 8_000 >= allowance - allowance / 4
        {
            branch.rate = branch
                .rate
                .saturating_add((branch.rate / RECOVERY_STEP_DIVISOR).max(1))
                .min(tree.limit);
        }
        branch.last_feedback = now;
        branch.offered_at_feedback = tree.offered;
        tree.rate = if tree.overflowed
            || tree
                .peers
                .iter()
                .any(|p| now.saturating_sub(p.last_feedback) >= FEEDBACK_TIMEOUT_MS)
        {
            0
        } else {
            tree.peers
                .iter()
                .fold(tree.limit, |rate, p| rate.min(p.rate))
        };
    }

    /// A confirmed external recovery event re-enables a known branch at its last
    /// conservative rate, without treating the event as delivery or increasing it.
    pub fn recover(&mut self, tree: u8, peer: NodeId, now: u64) {
        if now < self.last_time {
            return;
        }
        self.last_time = now;
        let Some(tree) = self.trees.get_mut(usize::from(tree)) else {
            return;
        };
        let Some(branch) = tree.peers.iter_mut().find(|branch| branch.peer == peer) else {
            return;
        };
        branch.last_feedback = now;
        branch.offered_at_feedback = tree.offered;
        tree.rate = if tree.overflowed
            || tree
                .peers
                .iter()
                .any(|p| now.saturating_sub(p.last_feedback) >= FEEDBACK_TIMEOUT_MS)
        {
            0
        } else {
            tree.peers
                .iter()
                .fold(tree.limit, |rate, p| rate.min(p.rate))
        };
    }

    /// Last computed safe rate, in bits per second; unknown tree IDs return zero.
    /// Call `select` or `feedback` with the current time to update freshness first.
    pub fn safe_rate(&self, tree: u8) -> u64 {
        self.trees
            .get(usize::from(tree))
            .map_or(0, |tree| tree.rate)
    }
}
