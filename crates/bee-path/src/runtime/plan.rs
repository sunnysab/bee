//! 计划就绪状态及其缓存的最早截止时间。
use super::budget::Charge;
use super::forward::Entry;
use bee_core::NodeId;
use bee_core::transport::TransportKind;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BranchKey {
    pub tree: u8,
    pub parent: NodeId,
    pub child: NodeId,
    pub transport: TransportKind,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Branch {
    pub generation: u64,
    pub ready_until: Option<u64>,
}

pub(super) struct Plan {
    pub version: u64,
    pub expires: u64,
    pub last_event: u64,
    pub branches: BTreeMap<BranchKey, Branch>,
    pub ready_deadline: Option<u64>,
    pub entries: Vec<Option<Entry>>,
    pub charge: Charge,
    pub deliver: bool,
    pub publish: bool,
    pub relay: bool,
}

impl Plan {
    pub fn recompute(&mut self) {
        self.ready_deadline = self
            .branches
            .values()
            .try_fold(self.expires, |min, b| b.ready_until.map(|until| min.min(until)));
    }

    pub fn forwardable(&self, now: u64) -> bool {
        self.ready_deadline
            .is_some_and(|until| now >= self.last_event && now < until)
    }

    pub fn expire_ready(&mut self, now: u64) -> bool {
        if now < self.last_event || now >= self.expires {
            return true;
        }
        if self
            .branches
            .values()
            .any(|b| b.ready_until.is_some_and(|until| until <= now))
        {
            return true;
        }
        false
    }
}
