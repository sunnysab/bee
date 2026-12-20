//! 本网治理根按单独批准的过境范围签发。首次由本地管理面签发，续签限已认证的持有人。
//! 代发成员可由路径选择结果指定，成员地址签发密钥没有过境签发权。

use super::{Message, Plane};
use crate::Node;
use bee_core::RpcFailure;
use bee_core::{
    Error, NodeId, Result, identity,
    ipam::issuer::RevocationTarget,
    management::peering_content_digest,
    peering::{
        WithdrawalTarget,
        transit::{
            TRANSIT_GRANT_MAX_TTL_SECS, TransitExpectation, TransitGrant, TransitQuery,
            TransitScope, TransitWithdrawal,
        },
    },
};

impl Node {
    pub(crate) fn answer_transit_query(
        &self,
        query: TransitQuery,
        declaration: [u8; 32],
    ) -> Option<TransitWithdrawal> {
        let plane = self.management_plane.as_ref()?;
        if plane.busy || plane.disabled || plane.materialization_failed {
            return None;
        }
        query.revocation(
            plane.signer.as_ref()?,
            self.authorized_config().ok()?,
            declaration,
        )
    }

    pub(crate) fn transit_delegation(
        &self,
        audience: [u8; 32],
        digest: [u8; 32],
    ) -> Result<&super::LocalGrantDelegation> {
        self.management_plane
            .as_ref()
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::NotEnabled,
            ))?
            .transit_delegation(audience, digest)
    }

    /// `holder` 是拟承担代发的本网成员。由治理根签署，绑定该成员当前 Ticket，
    /// 上限取成员、声明、Ticket 和过境凭证自身最短期限。原始源地址仍须另行认证。
    pub fn issue_transit_grant(
        &self,
        holder: NodeId,
        scope: TransitScope,
        wall: u64,
        now: u64,
    ) -> Result<TransitGrant> {
        self.management_plane
            .as_ref()
            .ok_or(Error::Governance(
                bee_core::management::GovernanceError::NotEnabled,
            ))?
            .sign_transit(self, holder, scope, None, wall, now)
    }
}

impl Plane {
    fn transit_delegation(
        &self,
        audience: [u8; 32],
        digest: [u8; 32],
    ) -> Result<&super::LocalGrantDelegation> {
        let (_, delegations) = self
            .grants
            .as_ref()
            .and_then(|service| service.signing.as_ref())
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerUnavailable))?;
        delegations
            .iter()
            .find(|item| {
                item.audience == audience
                    && item
                        .declaration
                        .encode()
                        .is_ok_and(|encoded| peering_content_digest(&encoded) == digest)
            })
            .ok_or(Error::Rpc(RpcFailure::TransitScopeDenied))
    }

    pub(in crate::management) fn renew_transit(
        &mut self,
        node: &Node,
        peer: NodeId,
        prior: &TransitGrant,
        wall: u64,
        now: u64,
    ) -> Result<TransitGrant> {
        if prior.node_id() != peer || prior.expires > wall.saturating_add(60) {
            return Err(Error::Rpc(RpcFailure::TransitRenewalDenied));
        }
        let service = self
            .grants
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerUnavailable))?;
        if !service.requests.take(1, now) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerRateLimited));
        }
        self.sign_transit(node, peer, prior.scope, Some(prior), wall, now)
    }

    fn sign_transit(
        &self,
        node: &Node,
        holder: NodeId,
        scope: TransitScope,
        prior: Option<&TransitGrant>,
        wall: u64,
        now: u64,
    ) -> Result<TransitGrant> {
        let state = node.grant_view(wall, now)?.state.as_ref();
        if self.busy
            || self.disabled
            || self.materialization_failed
            || self.has_pending_member_claims()
        {
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        let root = self
            .signer
            .as_ref()
            .filter(|key| key.public() == state.root())
            .ok_or(Error::Rpc(RpcFailure::TransitIssuerDenied))?;
        let revision = scope.approved_revision(state)?;
        let service = self
            .grants
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerUnavailable))?;
        let (member_signer, _) = service
            .signing
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerUnavailable))?;
        let delegation = self.transit_delegation(scope.audience, scope.declaration)?;
        delegation.check(state, member_signer.public(), wall)?;
        let d = &delegation.declaration;
        if TransitScope::for_declaration(d, scope.audience, scope.source, scope.destination)?
            != scope
        {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        for target in [
            WithdrawalTarget::Gateway(holder),
            WithdrawalTarget::Issuer(root.public()),
        ] {
            if service.issuer.is_revoked(
                RevocationTarget {
                    pair: scope.pair,
                    target,
                },
                d.generation,
            )? {
                return Err(Error::Rpc(RpcFailure::TransitRevisionDenied));
            }
        }
        node.check_member_lease(holder, now, false)?;
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::MembershipNotEnabled))?;
        let member = state
            .member(&holder, wall)
            .filter(|m| m.relay && m.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        let claims = enrollment.members.get(&holder, wall, now)?;
        if !claims.relay || !claims.data || identity::node_id(&claims.subject) != holder {
            return Err(Error::Rpc(RpcFailure::TransitHolderDenied));
        }
        if let Some(prior) = prior {
            prior.authorize(
                &TransitExpectation {
                    scope,
                    issuer: state.root(),
                    revision: Some(revision),
                    ticket_revision: claims.revision,
                },
                holder,
                scope.peering(),
                scope.source.addr(),
                scope.destination.addr(),
                wall,
            )?;
        }
        let ttl = TRANSIT_GRANT_MAX_TTL_SECS
            .min(enrollment.members.remaining(&holder, wall, now)? / 1000);
        let expires = wall
            .saturating_add(ttl)
            .min(member.expires)
            .min(claims.expires)
            .min(d.expires);
        if expires <= wall || prior.is_some_and(|old| old.expires >= expires) {
            return Err(Error::Rpc(RpcFailure::TransitTimeDenied));
        }
        TransitGrant {
            scope,
            subject: claims.subject,
            issuer: root.public(),
            ticket_revision: claims.revision,
            revision,
            not_before: wall,
            expires,
            signature: [0; 64],
        }
        .sign(root)
    }
}

impl Node {
    pub(super) fn renew_transit_grants(
        &mut self,
        plane: &mut Plane,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let own = self.id();
        let mut due = Vec::new();
        // 每轮只准备一个直邻发送批次，避免大量许可同时到期挤满治理队列。
        'links: for link in self.peering.dynamic_links.values_mut() {
            let Some(renewal) = link.governance.renewal.as_mut() else {
                continue;
            };
            if renewal.authority != own
                && !self
                    .session_engine
                    .hop_preferred
                    .contains_key(&renewal.authority)
            {
                continue;
            }
            for (index, grant) in link.transit_grants.iter().enumerate() {
                if grant.expires > wall.saturating_add(60)
                    || grant.expires <= wall
                    || grant.subject != link.local_grant.subject
                    || grant.scope.declaration != renewal.digest
                    || renewal
                        .transit_requests
                        .get(&index)
                        .is_some_and(|&(_, retry)| now < retry)
                    || grant.scope.approved_revision(&plane.state).ok() != Some(grant.revision)
                {
                    continue;
                }
                let id = bee_core::random()?;
                renewal
                    .transit_requests
                    .insert(index, (id, now.saturating_add(5000)));
                due.push((renewal.authority, id, grant.original().clone()));
                if due.len() == 4 {
                    break 'links;
                }
            }
        }
        let mut result = Ok(());
        for (authority, request_id, prior) in due {
            if authority == own {
                result = result.and(
                    plane
                        .renew_transit(self, own, &prior, wall, now)
                        .and_then(|grant| self.receive_transit(own, request_id, grant, wall)),
                );
            } else {
                let packet = plane.packet(Message::TransitRenew {
                    request_id,
                    prior: Box::new(prior),
                })?;
                plane.queue(authority, packet);
            }
        }
        result
    }

    pub(in crate::management) fn receive_transit(
        &mut self,
        peer: NodeId,
        request_id: [u8; 16],
        grant: TransitGrant,
        wall: u64,
    ) -> Result<()> {
        let own = self.id();
        let state = self.authorized_config()?;
        let (context, index) = self
            .peering
            .dynamic_links
            .values()
            .filter_map(|link| link.governance.renewal.as_ref())
            .filter(|renewal| renewal.authority == peer)
            .find_map(|renewal| {
                renewal
                    .transit_requests
                    .iter()
                    .find_map(|(&index, &(id, _))| {
                        (id == request_id).then_some((renewal.context, index))
                    })
            })
            .ok_or(Error::Invalid("PEERING_UNEXPECTED_RESPONSE"))?;
        let link = &self.peering.dynamic_links[&context.bytes()];
        let current = &link.transit_grants[index];
        let scope = current.scope;
        if grant.expires <= current.expires
            || grant.not_before < current.not_before
            || !grant.same_authorization(current)
        {
            return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
        }
        let grant = grant.verify()?;
        grant.authorize(
            &TransitExpectation {
                scope,
                issuer: state.root(),
                revision: scope.approved_revision(state).ok(),
                ticket_revision: link.local_grant.ticket_revision,
            },
            own,
            scope.peering(),
            scope.source.addr(),
            scope.destination.addr(),
            wall,
        )?;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("registered link");
        link.publish_transit(index, grant);
        link.governance
            .renewal
            .as_mut()
            .expect("pending renewal")
            .transit_requests
            .remove(&index);
        Ok(())
    }
}
