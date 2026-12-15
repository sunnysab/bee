//! 本网治理根按单独批准的过境范围签发。此入口仅由本地管理面调用，
//! 代发成员可由路径选择结果指定，成员地址签发密钥没有过境签发权。

use crate::Node;
use bee_core::{
    Error, NodeId, Result, identity,
    ipam::issuer::RevocationTarget,
    management::peering_content_digest,
    peering::{
        WithdrawalTarget,
        transit::{TRANSIT_GRANT_MAX_TTL_SECS, TransitGrant, TransitScope},
    },
};

impl Node {
    pub(crate) fn transit_delegation(
        &self,
        audience: [u8; 32],
        digest: [u8; 32],
    ) -> Result<&super::LocalGrantDelegation> {
        let (_, delegations) = self
            .management_plane
            .as_ref()
            .and_then(|plane| plane.grants.as_ref())
            .and_then(|service| service.signing.as_ref())
            .ok_or(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"))?;
        delegations
            .iter()
            .find(|item| {
                item.audience == audience
                    && item
                        .declaration
                        .encode()
                        .is_ok_and(|encoded| peering_content_digest(&encoded) == digest)
            })
            .ok_or(Error::Invalid("TRANSIT_SCOPE_DENIED"))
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
        let state = self.grant_view(wall, now)?.state.as_ref();
        let plane = self
            .management_plane
            .as_ref()
            .ok_or(Error::Invalid("MANAGEMENT_NOT_ENABLED"))?;
        if plane.busy
            || plane.disabled
            || plane.materialization_failed
            || plane.has_pending_member_claims()
        {
            return Err(Error::Invalid("PEERING_BAD_VIEW"));
        }
        let root = plane
            .signer
            .as_ref()
            .filter(|key| key.public() == state.root())
            .ok_or(Error::Invalid("TRANSIT_ISSUER_DENIED"))?;
        let revision = scope.approved_revision(state)?;
        let service = plane
            .grants
            .as_ref()
            .ok_or(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"))?;
        let (member_signer, _) = service
            .signing
            .as_ref()
            .ok_or(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"))?;
        let delegation = self.transit_delegation(scope.audience, scope.declaration)?;
        delegation.check(state, member_signer.public(), wall)?;
        let d = &delegation.declaration;
        if TransitScope::for_declaration(d, scope.audience, scope.source, scope.destination)?
            != scope
        {
            return Err(Error::Invalid("TRANSIT_SCOPE_DENIED"));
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
                return Err(Error::Invalid("TRANSIT_REVISION_DENIED"));
            }
        }
        self.check_member_lease(holder, now, false)?;
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        let member = state
            .member(&holder, wall)
            .filter(|m| m.relay && m.data)
            .ok_or(Error::Invalid("PEERING_MEMBER_INACTIVE"))?;
        let claims = enrollment.members.get(&holder, wall, now)?;
        if !claims.relay || !claims.data || identity::node_id(&claims.subject) != holder {
            return Err(Error::Invalid("TRANSIT_HOLDER_DENIED"));
        }
        let ttl = TRANSIT_GRANT_MAX_TTL_SECS
            .min(enrollment.members.remaining(&holder, wall, now)? / 1000);
        let expires = wall
            .saturating_add(ttl)
            .min(member.expires)
            .min(claims.expires)
            .min(d.expires);
        if expires <= wall {
            return Err(Error::Invalid("TRANSIT_TIME_DENIED"));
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
