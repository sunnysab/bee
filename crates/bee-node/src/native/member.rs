//! Private member deadline snapshots; no socket or actor authority.
use crate::Node;
use bee_core::RpcFailure;
use bee_core::{Error, Result};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(crate) struct MemberFence {
    pub(crate) revision: u64,
    pub(crate) deadline: Instant,
    pub(crate) management_head: (u64, bee_core::management::CommitId),
    pub(crate) management_deadline: Option<Instant>,
    pub(crate) wall: u64,
    pub(crate) sampled: Instant,
}

impl MemberFence {
    pub(crate) fn current_at(&self, now: Instant) -> bool {
        now < self.deadline
            && self
                .management_deadline
                .is_none_or(|deadline| now < deadline)
    }

    pub(crate) fn wall_at(&self, now: Instant) -> u64 {
        self.wall
            .saturating_add(now.saturating_duration_since(self.sampled).as_secs())
    }

    /// Merge independently established facts at one explicit monotonic comparison point.
    pub(crate) fn merge(self, next: Self, at: Instant) -> Result<Self> {
        if next.revision < self.revision
            || next.management_head.0 < self.management_head.0
            || (next.management_head.0 == self.management_head.0
                && next.management_head.1 != self.management_head.1)
        {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        let (wall, sampled) = if self.wall_at(at) >= next.wall_at(at) {
            (self.wall, self.sampled)
        } else {
            (next.wall, next.sampled)
        };
        Ok(Self {
            deadline: if next.revision == self.revision {
                self.deadline.min(next.deadline)
            } else {
                next.deadline
            },
            management_deadline: if next.management_head == self.management_head {
                match (self.management_deadline, next.management_deadline) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, deadline) => deadline,
                }
            } else {
                next.management_deadline
            },
            wall,
            sampled,
            ..next
        })
    }
}

#[derive(Default)]
pub(crate) struct MemberAnchor {
    clock: Option<(u64, Instant)>,
    pub(crate) fence: Option<MemberFence>,
}

impl MemberAnchor {
    fn observe(&mut self, wall: u64, at: Instant) -> u64 {
        if let Some((previous, sampled)) = self.clock {
            let projected =
                previous.saturating_add(at.saturating_duration_since(sampled).as_secs());
            if wall <= projected {
                return projected;
            }
        }
        self.clock = Some((wall, at));
        wall
    }
}

impl Node {
    pub(crate) fn native_member_now(&self, now: u64) -> u64 {
        self.access_gate
            .management_view
            .as_ref()
            .map_or(now, |view| {
                let elapsed =
                    u64::try_from(view.observed.elapsed().as_millis()).unwrap_or(u64::MAX);
                now.max(view.now.saturating_add(elapsed))
            })
    }

    pub(crate) fn native_member_fence(&self, now: u64, wall: u64) -> Result<MemberFence> {
        let mut anchor = self
            .native_member_anchor
            .try_lock()
            .map_err(|_| Error::Rpc(RpcFailure::NotAuthorized))?;
        let sampled = Instant::now();
        let now = self.native_member_now(now);
        let wall = self
            .access_gate
            .management_view
            .as_ref()
            .map_or(wall, |view| wall.max(view.wall_at(Some(now))));
        let wall = anchor.observe(wall, sampled);
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::ViewUnavailable,
            ))?;
        let management_member = view
            .active()
            .then(|| view.state.member(&self.id(), wall))
            .flatten()
            .ok_or(Error::Rpc(RpcFailure::NotAuthorized))?;
        let management_deadline = if management_member.expires == bee_core::management::PERMANENT {
            None
        } else {
            let millis = management_member
                .expires
                .checked_sub(wall)
                .and_then(|seconds| seconds.checked_mul(1000))
                .ok_or(Error::Rpc(RpcFailure::NotAuthorized))?
                .saturating_sub(999);
            Some(
                sampled
                    .checked_add(Duration::from_millis(millis))
                    .ok_or(Error::Rpc(RpcFailure::NotAuthorized))?,
            )
        };
        let state = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        state.authorization.ensure_healthy()?;
        let ticket = state
            .members
            .ticket(&self.id())
            .ok_or(Error::Rpc(RpcFailure::NotAuthorized))?;
        if ticket != &state.own || state.authorization.denied(ticket) {
            return Err(Error::Rpc(RpcFailure::LocalMemberRevoked));
        }
        self.trust.member(&self.id())?;
        let remaining = state.members.remaining(&self.id(), wall, now)?;
        let wall_remaining = ticket
            .claims
            .expires
            .saturating_sub(wall)
            .saturating_mul(1000)
            .saturating_sub(999);
        let deadline = sampled
            .checked_add(Duration::from_millis(
                remaining.saturating_sub(1).min(wall_remaining),
            ))
            .unwrap_or(sampled);
        let (anchor_wall, anchor_sampled) = anchor.clock.expect("clock observed");
        let next = MemberFence {
            revision: ticket.claims.revision,
            deadline,
            management_head: view.state.head(),
            management_deadline,
            wall: anchor_wall,
            sampled: anchor_sampled,
        };
        let merged = match anchor.fence {
            Some(previous) => previous.merge(next, sampled)?,
            None => next,
        };
        anchor.fence = Some(merged);
        if !merged.current_at(Instant::now()) {
            return Err(Error::Rpc(RpcFailure::NotAuthorized));
        }
        Ok(merged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_observations_survive_failure_without_fabricating_a_fence() {
        let at = Instant::now();
        let mut anchor = MemberAnchor::default();
        assert_eq!(anchor.observe(1000, at), 1000);
        assert_eq!(anchor.observe(999, at + Duration::from_millis(400)), 1000);
        assert_eq!(anchor.observe(1000, at + Duration::from_millis(900)), 1000);
        assert_eq!(anchor.clock, Some((1000, at)));
        assert_eq!(anchor.observe(0, at + Duration::from_millis(1100)), 1001);
        assert_eq!(anchor.observe(1010, at + Duration::from_millis(1200)), 1010);
        assert_eq!(anchor.observe(1, at + Duration::from_millis(2200)), 1011);
        assert!(anchor.fence.is_none());
    }

    #[test]
    fn merge_independent_ceilings_and_wall_high_water() {
        let at = Instant::now();
        let old = MemberFence {
            revision: 1,
            deadline: at + Duration::from_secs(10),
            management_head: (2, bee_core::management::CommitId::from_bytes([2; 32])),
            management_deadline: Some(at + Duration::from_secs(5)),
            wall: 1000,
            sampled: at,
        };
        let next = MemberFence {
            deadline: at + Duration::from_secs(20),
            management_deadline: None,
            wall: 999,
            sampled: at,
            ..old
        };
        let same = old.merge(next, at).unwrap();
        assert_eq!(same.deadline, old.deadline);
        assert_eq!(same.management_deadline, old.management_deadline);
        assert_eq!((same.wall, same.sampled), (old.wall, old.sampled));
        let renewed = old
            .merge(
                MemberFence {
                    management_head: (3, bee_core::management::CommitId::from_bytes([3; 32])),
                    ..next
                },
                at,
            )
            .unwrap();
        assert_eq!(renewed.deadline, old.deadline);
        assert_eq!(renewed.management_deadline, None);
        let ticket = old
            .merge(
                MemberFence {
                    revision: 2,
                    ..next
                },
                at,
            )
            .unwrap();
        assert_eq!(ticket.deadline, next.deadline);
        assert_eq!(ticket.management_deadline, old.management_deadline);
        assert!(!old.current_at(old.management_deadline.unwrap()));
        assert!(old.merge(MemberFence { revision: 0, ..old }, at).is_err());
        assert!(
            old.merge(
                MemberFence {
                    management_head: (1, bee_core::management::CommitId::from_bytes([1; 32])),
                    ..old
                },
                at
            )
            .is_err()
        );
        assert!(
            old.merge(
                MemberFence {
                    management_head: (2, bee_core::management::CommitId::from_bytes([3; 32])),
                    ..old
                },
                at
            )
            .is_err()
        );
        let finite = MemberFence {
            management_deadline: None,
            ..old
        }
        .merge(
            MemberFence {
                management_deadline: Some(at),
                ..old
            },
            at,
        )
        .unwrap();
        assert_eq!(finite.management_deadline, Some(at));
    }
}
