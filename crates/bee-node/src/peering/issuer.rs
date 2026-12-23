//! 成员级签发者委托：没有治理根本身私钥的成员可按根签发的短期 `PID1` 委托签发查询和访问材料。

use crate::Node;
use bee_core::{
    Error, Result, RpcFailure,
    peering::{
        authorization::{
            DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY, DELEGATION_PURPOSE_MEMBER,
            DELEGATION_PURPOSE_RELAY, PeeringAccessCredential, PeeringAccessQuery, PeeringIssuerDelegation,
            PeeringRelationId,
        },
        discovery::{DirectoryQuery, DirectoryRecord},
        privacy_relay::RelayCredential,
        relation_link::PeeringMemberCredential,
    },
};

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 安装治理根签发给本节点身份的短期签发委托；委托只对指定关系和用途生效。
    pub fn install_peering_issuer_delegation(&mut self, bytes: &[u8], wall: u64) -> Result<()> {
        let delegation = PeeringIssuerDelegation::decode(bytes)?;
        let relation = delegation.relation;
        if delegation.issuer != self.identity.public() {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        if delegation.network != state.network() {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| entry.relation.active_at(wall))
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
        if entry.relation.id(state.network(), state.root()).ok() != Some(relation) {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        delegation.verify(state.root(), state.network(), relation, delegation.purposes, wall)?;
        self.peering.enforcement.issuer_delegations.insert(relation, delegation);
        self.persist_peering_control()?;
        Ok(())
    }

    pub fn peering_issuer_delegation(&self, relation: PeeringRelationId) -> Option<&PeeringIssuerDelegation> {
        self.peering.enforcement.issuer_delegations.get(&relation)
    }

    fn peering_delegation(
        &self,
        relation: PeeringRelationId,
        purpose: u8,
        wall: u64,
    ) -> Result<PeeringIssuerDelegation> {
        let delegation = self
            .peering
            .enforcement
            .issuer_delegations
            .get(&relation)
            .cloned()
            .ok_or(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))?;
        if delegation.issuer != self.identity.public() || delegation.purposes & purpose != purpose {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        if delegation.network != state.network() {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        delegation.verify(state.root(), state.network(), relation, purpose, wall)?;
        Ok(delegation)
    }

    pub(crate) fn sign_peering_directory_query(
        &self,
        query: DirectoryQuery,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<DirectoryQuery> {
        if let Some(root) = self.management_signer() {
            return query.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_DISCOVERY, wall)?;
        query.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_directory_record(
        &self,
        record: DirectoryRecord,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<DirectoryRecord> {
        if let Some(root) = self.management_signer() {
            return record.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_DISCOVERY, wall)?;
        record.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_access_credential(
        &self,
        credential: PeeringAccessCredential,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringAccessCredential> {
        if let Some(root) = self.management_signer() {
            return credential.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_ACCESS, wall)?;
        credential.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_access_query(
        &self,
        query: PeeringAccessQuery,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringAccessQuery> {
        if let Some(root) = self.management_signer() {
            return query.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_ACCESS, wall)?;
        query.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_relay_credential(
        &self,
        credential: RelayCredential,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<RelayCredential> {
        if let Some(root) = self.management_signer() {
            return credential.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_RELAY, wall)?;
        credential.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_member_credential(
        &self,
        credential: PeeringMemberCredential,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringMemberCredential> {
        if let Some(root) = self.management_signer() {
            return credential.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_MEMBER, wall)?;
        credential.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn peering_can_issue(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY, wall)
    }

    pub(crate) fn peering_can_issue_purpose(&self, relation: PeeringRelationId, purposes: u8, wall: u64) -> bool {
        if self.management_signer().is_some() {
            return true;
        }
        self.peering
            .enforcement
            .issuer_delegations
            .get(&relation)
            .is_some_and(|delegation| {
                delegation.issuer == self.identity.public()
                    && delegation.purposes & purposes == purposes
                    && delegation.not_before <= wall
                    && (delegation.expires == u64::MAX || wall < delegation.expires)
            })
    }
}
