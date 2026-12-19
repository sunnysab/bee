//! 本机出口预留的计算。预留只从经过独立校验的计划推导。
use crate::multicast::{MulticastInput, MulticastPlan};
use bee_core::NodeId;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Charge {
    pub egress: u64,
    pub relay: u64,
}

impl Charge {
    pub fn max(self, other: Self) -> Self {
        Self {
            egress: self.egress.max(other.egress),
            relay: self.relay.max(other.relay),
        }
    }
}

pub(super) fn charge(
    input: &MulticastInput,
    plan: &MulticastPlan,
    local: NodeId,
) -> Option<Charge> {
    let mut egress = 0u64;
    for tree in &plan.trees {
        let count = tree.branches.get(&local).map_or(0, Vec::len);
        if count == 0 {
            continue;
        }
        let wire = (u128::from(tree.rate_bps) * u128::from(input.traffic.wire_bytes))
            .div_ceil(u128::from(input.traffic.payload_bytes));
        let wire = u64::try_from(wire).ok()?;
        egress = egress.checked_add(wire.checked_mul(u64::try_from(count).ok()?)?)?;
    }
    Some(Charge {
        egress,
        relay: if local == input.flow.publisher {
            0
        } else {
            egress
        },
    })
}
