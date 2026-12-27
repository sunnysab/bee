//! 跨网签名身份：治理根、受委派的签发服务或仅能代表自己的成员。

use crate::Node;
use bee_core::{
    Error, Result, RpcFailure,
    peering::{
        authorization::{
            DELEGATION_PURPOSE_ACCESS, DELEGATION_PURPOSE_DISCOVERY, DELEGATION_PURPOSE_MEMBER,
            DELEGATION_PURPOSE_RELAY, MemberScope, PeeringAccessCredential, PeeringIssuerDelegation, PeeringRelationId,
            RevocationPurpose,
        },
        discovery::{DirectoryQuery, DirectoryRecord},
        privacy_relay::RelayCredential,
        relation_link::PeeringMemberCredential,
    },
};

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 仅根可把已生效的身份和地址事实签成自用证明。请求中不接受角色、版本或地址。
    pub(super) fn issue_member_proof(
        &self,
        relation: PeeringRelationId,
        public: [u8; 32],
        wall: u64,
    ) -> Result<Option<PeeringIssuerDelegation>> {
        let Some(root) = self.management_signer() else {
            return Ok(None);
        };
        let Some((network, scope, expires)) =
            self.member_proof_facts(relation, bee_core::identity::node_id(&public), wall)?
        else {
            return Ok(None);
        };
        PeeringIssuerDelegation::sign_member(root, network, relation, public, scope, wall, expires).map(Some)
    }

    fn member_proof_facts(
        &self,
        relation: PeeringRelationId,
        node: bee_core::NodeId,
        wall: u64,
    ) -> Result<Option<(bee_core::NetworkId, MemberScope, u64)>> {
        use std::net::IpAddr;
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let entry = state
            .peering_relation(&relation.bytes())
            .filter(|entry| {
                entry.relation.active_at(wall)
                    && entry.relation.id(state.network(), state.root()).ok() == Some(relation)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        let Some(member) = state.member(&node, wall).filter(|member| member.data) else {
            return Ok(None);
        };
        let generation = entry.relation.generation;
        let purposes = if member.relay {
            &[RevocationPurpose::Access, RevocationPurpose::Relay][..]
        } else {
            &[RevocationPurpose::Access][..]
        };
        let version = self
            .peering
            .enforcement
            .floors
            .minimum_version(relation, state.network(), generation, purposes)
            .ok_or(Error::Rpc(RpcFailure::PeeringRevoked))?;
        let mut scope = MemberScope {
            generation,
            version,
            group: member.group.map(|g| g.get()),
            relay: member.relay,
            ipv4: None,
            ipv6: None,
        };
        let mut expires = entry.relation.expires.min(member.expires);
        // 治理预留优先于运行期租约，每个地址族至多选一个已验证的成员地址。
        for ipv6 in [false, true] {
            let Some(address) = self.peering_forward_address(node, wall, ipv6) else {
                continue;
            };
            let Some(deadline) = self.peering_member_address_deadline(node, address, wall) else {
                continue;
            };
            match address {
                IpAddr::V4(ip) => scope.ipv4 = Some(ip),
                IpAddr::V6(ip) => scope.ipv6 = Some(ip),
            }
            expires = expires.min(deadline);
        }
        if scope.ipv4.is_none() && scope.ipv6.is_none() {
            return Ok(None);
        }
        Ok(Some((state.network(), scope, expires)))
    }

    /// 只在成员凭据需要更新时检查地址事实。租期延长不等于原根签名可以被本机延长。
    pub(super) fn refresh_member_proof(&mut self, relation: PeeringRelationId, wall: u64, now: u64) -> Result<()> {
        let current = self.peering_issuer_delegation(relation).filter(|d| d.expires > wall);
        if current.is_some_and(|d| d.scope.is_none()) {
            return Ok(());
        }
        let root = self.management_signer();
        if current.is_none() && root.is_none() {
            // 由普通成员凭据申请路径处理初次申请。
            return Ok(());
        }
        let Some((network, scope, expires)) = self.member_proof_facts(relation, self.id(), wall)? else {
            return Ok(());
        };
        if let Some(proof) = current
            && proof.scope.is_some_and(|old| {
                old.generation == scope.generation
                    && old.version >= scope.version
                    && old.group == scope.group
                    && (!old.relay || scope.relay)
                    && old.ipv4 == scope.ipv4
                    && old.ipv6 == scope.ipv6
            })
            && proof.expires == expires
        {
            return Ok(());
        }
        if let Some(signer) = root {
            let proof = PeeringIssuerDelegation::sign_member(
                signer,
                network,
                relation,
                self.identity.public(),
                scope,
                wall,
                expires,
            )?;
            self.install_peering_issuer_delegation(&proof.encode(), wall)?;
        } else {
            self.peering_request_member_credential(relation, wall, now)?;
        }
        Ok(())
    }

    /// 安装绑定本节点身份的治理根签名证明，每条关系只保留一份。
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
        delegation.verify_scoped(state.root(), state.network(), relation, delegation.purposes, wall)?;
        self.check_local_member_scope(&delegation, wall)?;
        self.peering.enforcement.issuer_delegations.insert(relation, delegation);
        self.persist_peering_control()?;
        Ok(())
    }

    pub fn peering_issuer_delegation(&self, relation: PeeringRelationId) -> Option<&PeeringIssuerDelegation> {
        self.peering.enforcement.issuer_delegations.get(&relation)
    }

    fn check_local_member_scope(&self, delegation: &PeeringIssuerDelegation, wall: u64) -> Result<()> {
        let Some(scope) = delegation.scope else {
            return Ok(());
        };
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let relation = state
            .peering_relation(&delegation.relation.bytes())
            .filter(|entry| entry.relation.active_at(wall) && entry.relation.generation == scope.generation)
            .ok_or(Error::Rpc(RpcFailure::PeeringStaleGrant))?;
        if !self.peering.enforcement.floors.permits(
            delegation.relation,
            delegation.network,
            bee_core::peering::authorization::RevocationPurpose::Access,
            scope.generation,
            scope.version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let member = state
            .member(&self.id(), wall)
            .filter(|member| member.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if member.group.map(|g| g.get()) != scope.group
            || scope.relay && !member.relay
            || delegation.expires > relation.relation.expires.min(member.expires)
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        for address in scope
            .ipv4
            .map(std::net::IpAddr::V4)
            .into_iter()
            .chain(scope.ipv6.map(std::net::IpAddr::V6))
        {
            if self
                .peering_member_address_deadline(self.id(), address, wall)
                .is_none_or(|expires| expires < delegation.expires)
            {
                return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
            }
        }
        Ok(())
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
        delegation.verify_scoped(state.root(), state.network(), relation, purpose, wall)?;
        self.check_local_member_scope(&delegation, wall)?;
        Ok(delegation)
    }

    pub(crate) fn sign_peering_directory_query(
        &self,
        mut query: DirectoryQuery,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<DirectoryQuery> {
        if let Some(root) = self.management_signer() {
            return query.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_DISCOVERY, wall)?;
        query.expires = query.expires.min(delegation.expires);
        query.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_directory_record(
        &self,
        mut record: DirectoryRecord,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<DirectoryRecord> {
        if let Some(root) = self.management_signer() {
            return record.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_DISCOVERY, wall)?;
        record.expires = record.expires.min(delegation.expires);
        record.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn sign_peering_access_credential(
        &self,
        mut credential: PeeringAccessCredential,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringAccessCredential> {
        if let Some(root) = self.management_signer() {
            return credential.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_ACCESS, wall)?;
        credential.expires = credential.expires.min(delegation.expires);
        if let Some(scope) = delegation.scope {
            // 撤销水位只信任根认证的证明版本，成员不能自行递增。
            credential.policy_version = scope.version;
        }
        credential.with_delegation(delegation)?.sign(&self.identity)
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
        mut credential: PeeringMemberCredential,
        relation: PeeringRelationId,
        wall: u64,
    ) -> Result<PeeringMemberCredential> {
        if let Some(root) = self.management_signer() {
            return credential.sign(root);
        }
        let delegation = self.peering_delegation(relation, DELEGATION_PURPOSE_MEMBER, wall)?;
        credential.expires = credential.expires.min(delegation.expires);
        if let Some(scope) = delegation.scope {
            credential.policy_version = scope.version;
        }
        credential.with_delegation(delegation)?.sign(&self.identity)
    }

    pub(crate) fn peering_can_issue(&self, relation: PeeringRelationId, wall: u64) -> bool {
        self.peering_can_issue_purpose(relation, DELEGATION_PURPOSE_ACCESS | DELEGATION_PURPOSE_DISCOVERY, wall)
    }

    /// 当前签发身份的可用截止时间：根本机签名时不受委托期限限制，否则取委托期限。
    pub(crate) fn peering_issuer_deadline(&self, relation: PeeringRelationId, purpose: u8, wall: u64) -> Result<u64> {
        if self.management_signer().is_some() {
            return Ok(u64::MAX);
        }
        Ok(self.peering_delegation(relation, purpose, wall)?.expires)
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
                    && self.check_local_member_scope(delegation, wall).is_ok()
            })
    }
}
