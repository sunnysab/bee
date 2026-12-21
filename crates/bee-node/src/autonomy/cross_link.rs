//! 跨网链路的发布、撤销和同步。
use super::*;

impl Node {
    /// 动态层仅在核验当前 READY 会话及实际报文来源后调用。
    #[cfg(target_os = "linux")]
    pub(crate) fn receive_cross_link(
        &mut self,
        session: &CrossLinkSession,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let record = Record::decode(bytes)?;
        if session.local != self.id()
            || record.id() != session.peer
            || record.network != session.peer_network
        {
            return Err(Error::Invalid("CROSS_PEERING_MISMATCH"));
        }
        let state = self
            .enrollment
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        if session.local_boot != state.autonomy.boot {
            return Err(Error::Invalid("CROSS_PEERING_MISMATCH"));
        }
        state.members.get(&session.local, wall, now)?;
        let inserted =
            state
                .autonomy
                .topology
                .insert_cross_link(record.clone(), session, wall, now)?;
        if !state
            .autonomy
            .cross_links
            .iter()
            .any(|(prior, _)| same_cross_session(prior, session))
        {
            state.autonomy.cross_links.push((*session, 0));
        }
        if inserted {
            self.flood(
                cross_record_key(&record)?,
                bytes.to_vec(),
                record.expires,
                FloodSource::Local,
                wall,
                now,
            );
        }
        Ok(())
    }

    /// 会话关闭或替换时撤销旧事实；迟到的关闭不会撤销新会话。
    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw_cross_link(&mut self, session: &CrossLinkSession) {
        if let Some(state) = self.enrollment.as_mut() {
            state.autonomy.topology.remove_cross_link_session(session);
            state
                .autonomy
                .cross_links
                .retain(|(prior, _)| !same_cross_session(prior, session));
        }
    }

    /// 只在旧会话仍处于 READY 且授权有效时发布撤销声明。
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_cross_link_down(
        &mut self,
        session: &CrossLinkSession,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !self.cross_link_sessions(wall, now).iter().any(|current| {
            same_cross_session(current, session)
                && current.expires == session.expires
                && current.deadline == session.deadline
        }) {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        self.publish_cross_link(session, false, wall, now)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn publish_cross_link(
        &mut self,
        session: &CrossLinkSession,
        up: bool,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let expires = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?
            .own
            .claims
            .expires
            .min(session.expires)
            .min(wall.saturating_add(30));
        let sequence = self.next_record_sequence()?;
        let record = Record::sign(
            Body::CrossLink {
                peer_network: session.peer_network,
                neighbor: session.peer,
                boot: session.local_boot,
                peer_boot: session.peer_boot,
                proof: session.proof,
                up,
                transport: session.transport,
                cost: crate::metrics::link_cost(None, true),
                peering: session.peering,
            },
            &self.identity,
            self.trust.network,
            sequence,
            wall,
            expires,
        )?;
        let bytes = record.encode()?;
        self.enrollment
            .as_mut()
            .expect("membership checked")
            .autonomy
            .topology
            .insert_cross_link(record.clone(), session, wall, now)?;
        self.flood(
            cross_record_key(&record)?,
            bytes.clone(),
            expires,
            FloodSource::Local,
            wall,
            now,
        );
        self.send_cross_link(session, &bytes, wall, now)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sync_cross_links(&mut self, wall: u64, now: u64) {
        let sessions = self.cross_link_sessions(wall, now);
        let own = self.id();
        let Some(state) = self.enrollment.as_mut() else {
            return;
        };
        let boot = state.autonomy.boot;
        let authorized = state.members.get(&own, wall, now).is_ok();
        let sessions: Vec<_> = sessions
            .into_iter()
            .filter(|session| {
                authorized
                    && session.local == own
                    && session.local_boot == boot
                    && session.expires > wall
                    && session.deadline > now
            })
            .collect();
        let prior = std::mem::take(&mut state.autonomy.cross_links);
        for (old, _) in &prior {
            if !sessions.iter().any(|current| {
                same_cross_session(old, current)
                    && old.expires == current.expires
                    && old.deadline == current.deadline
            }) {
                state.autonomy.topology.remove_cross_link_session(old);
            }
        }
        let mut tracked = Vec::with_capacity(sessions.len());
        for session in sessions {
            let next = prior
                .iter()
                .find(|(old, _)| {
                    same_cross_session(old, &session)
                        && old.expires == session.expires
                        && old.deadline == session.deadline
                })
                .map_or(0, |(_, next)| *next);
            tracked.push((session, next));
        }
        state.autonomy.cross_links = tracked;
        let due: Vec<_> = state
            .autonomy
            .cross_links
            .iter_mut()
            .filter_map(|(session, next)| {
                if *next > now {
                    return None;
                }
                *next = now.saturating_add(REFRESH);
                Some(*session)
            })
            .collect();
        for session in due {
            if let Err(error) = self.publish_cross_link(&session, true, wall, now) {
                if let Some(state) = self.enrollment.as_mut()
                    && let Some((_, next)) =
                        state.autonomy.cross_links.iter_mut().find(|(current, _)| {
                            same_cross_session(current, &session)
                                && current.expires == session.expires
                                && current.deadline == session.deadline
                        })
                {
                    *next = now.saturating_add(CROSS_LINK_RETRY);
                }
                self.stats.control_errors += 1;
                self.record_drop(error);
            }
        }
    }

    // 周期重发用于修复公告丢失，控制器另在代发许可或会话变化时提前发布。
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_gateways(&mut self, wall: u64, now: u64, periodic: bool) {
        let Some(contexts) = self.gateway_advertisement(wall, now, periodic) else {
            return;
        };
        let Some(state) = self.enrollment.as_ref() else {
            return;
        };
        let boot = state.autonomy.boot;
        if !periodic {
            let topology = &state.autonomy.topology;
            if !self.management_ready()
                || topology.node_record(&self.id(), wall, now).is_none()
                || topology
                    .gateway_contexts(&self.id(), wall, now)
                    .unwrap_or_default()
                    == contexts
            {
                return;
            }
        }
        if let Err(error) = self.publish_record(Body::Gateways { boot, contexts }, wall, now) {
            self.stats.control_errors += 1;
            self.record_drop(error);
        }
    }
}
