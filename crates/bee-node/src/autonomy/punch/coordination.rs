//! 同网协调只选择控制下一跳，不安装或改变业务路径。
use super::*;

#[derive(Clone, Default)]
pub(super) struct Control {
    helper: Option<NodeId>,
    generation: Option<u64>,
    failure: Option<&'static str>,
    handshake: Option<bee_core::PathId>,
    auth_error: Option<&'static str>,
}

impl Control {
    pub(super) fn reason(&self) -> Option<&'static str> {
        self.auth_error.or(self.failure)
    }

    pub(super) fn check_generation(&self, generation: u64) -> Result<()> {
        if self.generation.is_some_and(|prior| prior != generation) {
            return Err(Error::Punch(bee_core::PunchError::Conflict));
        }
        Ok(())
    }

    pub(super) fn ack(&mut self, ingress: NodeId, generation: u64) {
        self.helper = Some(ingress);
        self.generation = Some(generation);
        if self.failure != Some("denied") {
            self.failure = None;
        }
    }
}

/// 协调、探测和邻居认证分别报告；不代表业务已选用该路径。
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PunchDiagnostic {
    pub helper: Option<NodeId>,
    pub stage: &'static str,
    pub reason: &'static str,
    pub authentication: &'static str,
}

fn failure(error: &Error) -> &'static str {
    match error {
        Error::Access(_)
        | Error::Rpc(_)
        | Error::Path(
            bee_core::PathError::PolicyNoDirectPath
            | bee_core::PathError::PolicyNoRelayPath
            | bee_core::PathError::PolicyConflict
            | bee_core::PathError::PolicyFamilyDenied
            | bee_core::PathError::PolicyDirectOnly,
        )
        | Error::Transport(bee_core::TransportError::PolicyDatagramDenied | bee_core::TransportError::PolicyClosed) => {
            "denied"
        }
        Error::Transport(
            bee_core::TransportError::NativeRateLimited
            | bee_core::TransportError::PolicyRateLimited
            | bee_core::TransportError::OutputLimited,
        )
        | Error::Path(bee_core::PathError::ResourceLimited)
        | Error::Punch(bee_core::PunchError::ResourceLimited) => "rate_limited",
        Error::Path(
            bee_core::PathError::NoNeighbor
            | bee_core::PathError::NoPath
            | bee_core::PathError::NoSession
            | bee_core::PathError::SocketFamilyMismatch,
        )
        | Error::Label(bee_core::LabelError::HopAuthNotInstalled)
        | Error::Io(_) => "no_control_path",
        _ => "send_failed",
    }
}

impl Node {
    fn punch_hop_allowed(&self, next: NodeId, peer: NodeId, now: u64) -> bool {
        self.neighbor_epoch(next).is_some()
            && self.check_member_lease(next, now, false).is_ok()
            && self.path_runtime.check_neighbor_policy(next).is_ok()
            && (next == peer
                || (self.trust.member(&next).is_ok_and(|m| m.relay)
                    && self.access_gate.management_relay_allowed(next, now)))
    }

    pub(in crate::autonomy) fn punch_relays(&self, peer: NodeId, now: u64) -> Vec<NodeId> {
        let Some(e) = &self.enrollment else { return Vec::new() };
        let live = self.live(now);
        let mut helpers = Vec::new();
        for next in self
            .path_runtime
            .routes
            .get(&peer)
            .into_iter()
            .chain(e.autonomy.seeds.keys())
            .chain(live.iter())
            .copied()
            .filter(|next| *next != peer)
            .chain(std::iter::once(peer))
        {
            if live.contains(&next) && !helpers.contains(&next) && self.punch_hop_allowed(next, peer, now) {
                helpers.push(next);
                if helpers.len() == 8 {
                    break;
                }
            }
        }
        helpers
    }

    pub(in crate::autonomy) fn punch_relay(&self, peer: NodeId, now: u64) -> Option<NodeId> {
        self.punch_relays(peer, now).first().copied()
    }

    pub(super) fn punch_control_next(&self, peer: NodeId, now: u64) -> Result<NodeId> {
        let live = self.live(now);
        [Some(peer), self.path_runtime.routes.get(&peer).copied()]
            .into_iter()
            .flatten()
            .find(|next| live.contains(next) && self.punch_hop_allowed(*next, peer, now))
            .ok_or(Error::Path(bee_core::PathError::NoPath))
    }

    // 只在下一次 Directory 已扣费的请求上轮换；不因本地限流或拒绝另开事务。
    pub(super) fn next_punch_helper(&self, peer: NodeId, now: u64) -> Result<Option<NodeId>> {
        let helpers = self.punch_relays(peer, now);
        if let Some(round) = self
            .enrollment
            .as_ref()
            .and_then(|e| e.autonomy.punch.rounds.get(&peer))
            .filter(|r| r.deadline > now)
        {
            let control = &round.control;
            if control.failure == Some("denied") || control.auth_error == Some("denied") {
                return Err(Error::Access(bee_core::AccessError::RelayDenied));
            }
            if let Some(index) = helpers.iter().position(|h| Some(*h) == control.helper) {
                let rotate =
                    control.failure == Some("no_control_path") || (control.failure.is_none() && !round.acknowledged);
                return Ok(Some(helpers[(index + usize::from(rotate)) % helpers.len()]));
            }
        }
        Ok(helpers.first().copied())
    }

    pub(super) fn submit_punch_request(
        &mut self,
        helper: NodeId,
        peer: NodeId,
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let result = self.send_new(helper, peer, payload, wall, now);
        let control = &mut self
            .enrollment
            .as_mut()
            .expect("enabled")
            .autonomy
            .punch
            .rounds
            .get_mut(&peer)
            .expect("active round")
            .control;
        control.helper = Some(helper);
        control.failure = result.as_ref().err().map(failure);
        result?;
        self.punch_count(peer, true);
        Ok(())
    }

    pub(super) fn punch_auth_started(&mut self, peer: NodeId, id: bee_core::PathId) {
        if let Some(round) = self
            .enrollment
            .as_mut()
            .and_then(|e| e.autonomy.punch.rounds.get_mut(&peer))
        {
            round.control.handshake = Some(id);
            round.control.auth_error = None;
        }
    }

    // 仅记录本轮证明后发起的握手。其他拨号及仍可重传的错误不能归因于该事务。
    pub(crate) fn punch_auth_finished(
        &mut self,
        peer: NodeId,
        id: bee_core::PathId,
        result: Option<&Result<Vec<Datagram>>>,
    ) {
        let Some(round) = self
            .enrollment
            .as_mut()
            .and_then(|e| e.autonomy.punch.rounds.get_mut(&peer))
        else {
            return;
        };
        if round.control.handshake != Some(id) {
            return;
        }
        round.control.handshake = None;
        match result {
            Some(Err(error)) => self.note_punch_auth_error(peer, error),
            Some(Ok(_)) => round.control.auth_error = None,
            None => round.control.auth_error = Some("timeout"),
        }
    }

    pub(super) fn note_punch_auth_error(&mut self, peer: NodeId, error: &Error) {
        if let Some(round) = self
            .enrollment
            .as_mut()
            .and_then(|e| e.autonomy.punch.rounds.get_mut(&peer))
        {
            round.control.auth_error = Some(match failure(error) {
                "denied" => "denied",
                "rate_limited" => "rate_limited",
                _ => "authentication_failed",
            });
        }
    }

    pub fn punch_diagnostic(&self, peer: NodeId, wall: u64, now: u64) -> PunchDiagnostic {
        let state = self.enrollment.as_ref().map(|e| &e.autonomy);
        let round = state.and_then(|s| s.punch.rounds.get(&peer));
        let helper = round.and_then(|r| r.control.helper).filter(|h| *h != peer);
        let mut info = PunchDiagnostic {
            helper,
            stage: "idle",
            reason: "none",
            authentication: "not_started",
        };
        if self.check_member_lease(peer, now, true).is_err()
            || self.check_member_lease(self.id(), now, true).is_err()
            || self.check_discovery_management(peer, wall, now).is_err()
            || self.path_runtime.check_neighbor_policy(peer).is_err()
        {
            info.reason = "denied";
        } else if self.neighbor_epoch(peer).is_some() && self.live(now).contains(&peer) {
            info.stage = "direct";
            info.authentication = "authenticated";
        } else if self
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer && h.mode == Mode::NeighborAuth)
        {
            info.stage = "authenticating";
            info.authentication = "pending";
        } else if let Some(r) = round
            && let Some(reason) = r.control.reason()
        {
            info.stage = "backoff";
            info.reason = reason;
            if r.control.auth_error.is_some() {
                info.authentication = if reason == "timeout" { "timeout" } else { "failed" };
            }
        } else if round.is_some_and(|r| r.deadline <= now) {
            info.stage = "backoff";
            info.reason = "timeout";
        } else if self.punch_entries(wall, now).is_none()
            || state
                .and_then(|s| s.directory.current(&peer, now))
                .is_none_or(|(_, hints)| hints.is_empty())
        {
            info.reason = "no_announcement";
        } else if self.punch_relay(peer, now).is_none() {
            info.reason = "no_control_path";
        } else if let Some(r) = round {
            info.stage = if !r.proved.is_empty() {
                "proved"
            } else if r.sent.is_empty() {
                "coordinating"
            } else {
                "probing"
            };
        }
        info
    }
}
