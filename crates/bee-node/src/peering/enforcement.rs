use crate::Node;
use bee_core::management::{CommitId, RuleId};
use bee_core::{
    Error, NetworkId, Result, RpcFailure,
    peering::{
        authorization::{
            AccessRequest, PeeringAccessCredential, PeeringAuthorizationFloor, PeeringFlowKey, PeeringFlowTable,
            PeeringIssuerDelegation, PeeringRelationId, PeeringRevocation, RevocationPurpose,
        },
        discovery::{DirectoryCache, DirectoryMember, DirectoryRecord},
        privacy_relay::{RelayChannelTable, RelayCredential, RelayId, RelayRegistration, RelayRegistry},
        relation_link::PeeringMemberCredential,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const ACCESS_CREDENTIAL_LIMIT: usize = 256;
const FLOW_DECISION_LIMIT: usize = 1024;

/// 一次已评估的访问规则结论；治理链头、成员组或规则到期变化后就不能复用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowDecisionKey {
    relation: PeeringRelationId,
    request: bee_core::peering::authorization::AccessRequest,
    initiator_group: Option<u32>,
    target_group: Option<u32>,
    epoch: u64,
    head_sequence: u64,
    head: CommitId,
}

#[derive(Clone, Copy, Debug)]
struct CachedFlowDecision {
    rule: RuleId,
    version: u64,
    expires: u64,
}

/// 仅对在途申请限频；不承载授权或撤销水位。时间单位为单调毫秒。
#[derive(Default)]
pub(super) struct AccessRequests {
    pending: BTreeMap<AccessRequest, u64>,
}

impl AccessRequests {
    const LIMIT: usize = 1024;
    const WINDOW_MS: u64 = 2_000;

    pub(super) fn begin(&mut self, request: AccessRequest, now: u64) -> Result<bool> {
        if self.pending.get(&request).is_some_and(|until| *until > now) {
            return Ok(false);
        }
        if self.pending.len() >= Self::LIMIT {
            self.prune(now);
            if self.pending.len() >= Self::LIMIT {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
        }
        self.pending.insert(request, now.saturating_add(Self::WINDOW_MS));
        Ok(true)
    }

    pub(super) fn prune(&mut self, now: u64) {
        self.pending.retain(|_, until| *until > now);
    }

    pub(super) fn remove(&mut self, request: &AccessRequest) {
        self.pending.remove(request);
    }

    fn clear_relation(&mut self, relation: PeeringRelationId) {
        self.pending.retain(|request, _| request.relation != relation);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CredentialSource {
    Negotiated,
    Administrator,
}

/// 进程内临时状态；重启时不恢复中继注册或通道。
#[derive(Default)]
pub(crate) struct EnforcementState {
    pub(crate) credentials: BTreeMap<[u8; 32], PeeringAccessCredential>,
    pub(super) persistent_credentials: BTreeSet<[u8; 32]>,
    credential_index: BTreeMap<(PeeringRelationId, NetworkId, u64), BTreeSet<[u8; 32]>>,
    flow_decisions: BTreeMap<FlowDecisionKey, CachedFlowDecision>,
    pub(crate) floors: PeeringAuthorizationFloor,
    pub(super) floor_path: Option<PathBuf>,
    pub(crate) control_path: Option<PathBuf>,
    /// Gateway-local exact Guest publication opt-in, keyed by relation and GuestID.
    /// This list can only narrow publication; governance still authorizes the target and access.
    pub(crate) guest_publications: BTreeMap<PeeringRelationId, BTreeMap<bee_core::NodeId, u64>>,
    /// Pending address-targeted directory queries; replies only supplement the relation
    /// address index instead of replacing the full Member directory cache.
    pub(crate) directory_targets: BTreeMap<PeeringRelationId, BTreeMap<std::net::IpAddr, u64>>,
    /// Address-targeted directory replies that are not part of the full Member directory view.
    pub(crate) directory_target_members: BTreeMap<(PeeringRelationId, std::net::IpAddr), (DirectoryMember, u64)>,
    pub(crate) flows: PeeringFlowTable,
    pub(crate) registry: RelayRegistry,
    pub(crate) relay_credentials: BTreeMap<RelayId, RelayCredential>,
    pub(super) registrations: BTreeMap<bee_core::peering::privacy_relay::RelayId, (PeeringRelationId, u64)>,
    pub(crate) channels: RelayChannelTable,
    pub(crate) privacy: super::privacy_wire::PrivacyWireState,
    pub(crate) directory: DirectoryCache<DirectoryRecord>,
    pub(crate) endpoints: super::endpoints::EndpointStore,
    pub(crate) relation_dht_bindings: BTreeMap<PeeringRelationId, super::endpoints::RelationDhtBinding>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht: Option<super::relation_dht::RelationDht>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_keys: BTreeMap<PeeringRelationId, super::relation_dht::RelationDhtKey>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_status: BTreeMap<super::relation_dht::FamilyKey, super::relation_dht::RelationDhtStatus>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_effective: BTreeMap<PeeringRelationId, super::relation_dht::RelationDhtEffective>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_sent: Vec<super::relation_dht::RelationDhtBindingConfig>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_sent_at: u64,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) entry_confirmations:
        BTreeMap<(PeeringRelationId, usize, std::net::SocketAddr), super::relation_dht::EntryConfirmation>,
    /// 每位分别记录 DHT 可用来源：目录、可发送入口、活动路径；任一来源从可用转为不可用都触发提前刷新。
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_availability: BTreeMap<PeeringRelationId, u8>,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_quota: super::relation_dht::RelationDhtQuota,
    #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
    pub(crate) relation_dht_clock: Option<(u64, std::time::Instant)>,
    pub(crate) directory_requested: BTreeMap<PeeringRelationId, u64>,
    pub(crate) directory_refreshed: BTreeMap<PeeringRelationId, u64>,
    pub(crate) directory_return: super::directory::ReturnPathState,
    pub(super) access_requested: AccessRequests,
    pub(crate) issuer_delegations: BTreeMap<PeeringRelationId, PeeringIssuerDelegation>,
    pub(crate) relation_wire: super::relation_wire::RelationWireState,
    pub(crate) privacy_member: super::privacy_member::PrivacyMemberState,
    pub(crate) service: super::service::ServiceState,
    pub(crate) forwarded: BTreeMap<PeeringRelationId, (u64, u64)>,
}

impl EnforcementState {
    pub(crate) fn credentials_for(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        generation: u64,
    ) -> impl Iterator<Item = &PeeringAccessCredential> {
        self.credential_index
            .get(&(relation, network, generation))
            .into_iter()
            .flatten()
            .filter_map(|digest| self.credentials.get(digest))
    }

    fn rebuild_credential_index(&mut self) {
        self.credential_index.clear();
        for (digest, credential) in &self.credentials {
            self.credential_index
                .entry((credential.relation, credential.issuing_network, credential.generation))
                .or_default()
                .insert(*digest);
        }
    }

    fn retain_credentials(&mut self, mut keep: impl FnMut(&PeeringAccessCredential) -> bool) {
        self.credentials.retain(|_, entry| keep(entry));
        self.persistent_credentials
            .retain(|id| self.credentials.contains_key(id));
        self.rebuild_credential_index();
    }

    fn remove_credential(&mut self, digest: &[u8; 32]) {
        self.persistent_credentials.remove(digest);
        if let Some(credential) = self.credentials.remove(digest) {
            let key = (credential.relation, credential.issuing_network, credential.generation);
            if let Some(digests) = self.credential_index.get_mut(&key) {
                digests.remove(digest);
                if digests.is_empty() {
                    self.credential_index.remove(&key);
                }
            }
        }
    }

    fn install_credential(&mut self, credential: PeeringAccessCredential, now: u64) -> Result<()> {
        if !self.floors.permits(
            credential.relation,
            credential.issuing_network,
            RevocationPurpose::Access,
            credential.generation,
            credential.policy_version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        self.retain_credentials(|entry| entry.expires > now);
        let digest = credential.digest()?;
        if !self.credentials.contains_key(&digest) && self.credentials.len() >= ACCESS_CREDENTIAL_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let index_key = (credential.relation, credential.issuing_network, credential.generation);
        // 新凭据只替换材料；已有流在每次转发时重新核对全部规则、成员组、
        // 凭据和撤销水位，不能仅因版本递增就把仍获许可的长连接丢弃。
        // 只有新签发且覆盖请求的材料才能结束在途等待；旧响应重放不解除续期限频。
        if !self.credentials.contains_key(&digest) {
            self.access_requested.pending.retain(|request, _| {
                !credential.matches_request(request, now) || credential.check_member_signer(request.target).is_err()
            });
        }
        self.credentials.insert(digest, credential);
        self.credential_index.entry(index_key).or_default().insert(digest);
        Ok(())
    }

    fn install_revocation(
        &mut self,
        revocation: &PeeringRevocation,
        root: [u8; 32],
        network: NetworkId,
        relation: PeeringRelationId,
    ) -> Result<bool> {
        let mut candidate = self.floors.clone();
        let changed = candidate.admit(revocation, root, network, relation)?;
        if !changed {
            return Ok(false);
        }
        if let Some(path) = &self.floor_path {
            candidate.save(path)?;
        }
        self.floors = candidate;
        if matches!(
            revocation.purpose,
            RevocationPurpose::Access | RevocationPurpose::Relation
        ) {
            self.flows
                .advance_floor(relation, revocation.generation, revocation.policy_version);
            let floors = self.floors.clone();
            self.retain_credentials(|entry| {
                floors.permits(
                    entry.relation,
                    entry.issuing_network,
                    RevocationPurpose::Access,
                    entry.generation,
                    entry.policy_version,
                )
            });
            self.clear_access_runtime(relation);
        }
        if matches!(
            revocation.purpose,
            RevocationPurpose::Relay | RevocationPurpose::Relation
        ) {
            self.clear_relay_runtime(relation);
        }
        if revocation.purpose == RevocationPurpose::Relation {
            self.clear_directory_runtime(relation);
        }
        Ok(true)
    }

    fn clear_access_runtime(&mut self, relation: PeeringRelationId) {
        // 流表不保存签发网络，不能保留关系内无法核验的旧流。
        self.flows.remove_relation(relation);
        self.flow_decisions.retain(|key, _| key.relation != relation);
        self.access_requested.clear_relation(relation);
        self.relation_wire.revoke_access(relation);
        self.directory_return.clear_relation(relation);
        self.service.revoke_pending(relation);
    }

    fn clear_relay_runtime(&mut self, relation: PeeringRelationId) {
        self.registry.revoke_relation(relation);
        self.relay_credentials
            .retain(|_, credential| credential.relation != relation);
        self.registrations.retain(|_, (entry, _)| *entry != relation);
        self.channels.revoke_relation(relation);
        self.privacy.revoke_relation(relation);
        self.privacy_member.revoke_relation(relation);
        self.service.revoke_pending(relation);
    }

    fn clear_directory_runtime(&mut self, relation: PeeringRelationId) {
        self.endpoints.clear_runtime(relation);
        self.directory.clear_relation(relation);
        self.directory_requested.remove(&relation);
        self.directory_refreshed.remove(&relation);
        self.directory_targets.remove(&relation);
        self.directory_target_members.retain(|(entry, _), _| *entry != relation);
        self.service.revoke_relation(relation);
        self.relation_wire.revoke_relation(relation);
    }

    pub(crate) fn clear_relation_runtime(&mut self, relation: PeeringRelationId) -> bool {
        let had_credentials = self.credentials.values().any(|entry| entry.relation == relation);
        if had_credentials {
            self.retain_credentials(|entry| entry.relation != relation);
        }
        self.clear_access_runtime(relation);
        self.clear_relay_runtime(relation);
        self.clear_directory_runtime(relation);
        had_credentials
    }

    fn cached_flow_decision(&self, key: &FlowDecisionKey, wall: u64) -> Option<CachedFlowDecision> {
        self.flow_decisions
            .get(key)
            .copied()
            .filter(|decision| decision.expires > wall)
    }

    fn remember_flow_decision(&mut self, key: FlowDecisionKey, decision: CachedFlowDecision, wall: u64) {
        if self.flow_decisions.len() >= FLOW_DECISION_LIMIT {
            self.flow_decisions.retain(|_, entry| entry.expires > wall);
        }
        if self.flow_decisions.len() >= FLOW_DECISION_LIMIT {
            self.flow_decisions.clear();
        }
        self.flow_decisions.insert(key, decision);
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::super::status_projection::{missing_reasons, purpose_status};
    use super::*;
    use bee_core::{
        identity::Identity,
        peering::{
            authorization::{AccessDirection, AccessRequest},
            privacy_relay::{
                RelayCredential, RelayEndpoint, RelayId, RelayQuota, RelayRegistration, RelaySession, RelaySessionKey,
            },
        },
    };
    use std::net::SocketAddr;

    fn credential(root: &Identity, relation: PeeringRelationId, version: u64, expires: u64) -> PeeringAccessCredential {
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: [1; 32],
            target: [2; 32],
            initiator_address: "10.0.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 12000,
            destination_port: 443,
        };
        PeeringAccessCredential::new(relation, [3; 6], &request, 1, version, 10, expires)
            .unwrap()
            .sign(root)
            .unwrap()
    }

    #[test]
    fn revocation_rejects_equal_and_older_credentials() {
        let root = Identity::generate().unwrap();
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let mut state = EnforcementState::default();
        let old = credential(&root, relation, 1, 30);
        state.install_credential(old.clone(), 11).unwrap();
        let revoke = PeeringRevocation::unsigned(relation, [3; 6], RevocationPurpose::Access, 1, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        assert!(
            state
                .install_revocation(&revoke, root.public(), [3; 6], relation)
                .unwrap()
        );
        assert!(state.credentials.is_empty());
        assert!(state.install_credential(old, 11).is_err());
        assert!(
            !state
                .install_revocation(&revoke, root.public(), [3; 6], relation)
                .unwrap()
        );
        state
            .install_credential(credential(&root, relation, 2, 30), 11)
            .unwrap();
    }

    #[test]
    fn relay_revocation_keeps_access_flows_until_access_revocation() {
        let root = Identity::generate().unwrap();
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: [1; 32],
            target: [2; 32],
            initiator_address: "10.0.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 12000,
            destination_port: 443,
        };
        let key = bee_core::peering::authorization::PeeringFlowKey::from_request(&request);
        let mut state = EnforcementState::default();
        state
            .flows
            .authorize_new(
                key,
                bee_core::management::RuleId::try_from([1; 16]).unwrap(),
                1,
                1,
                30,
                30,
                false,
                10,
            )
            .unwrap();
        let relay = PeeringRevocation::unsigned(relation, [3; 6], RevocationPurpose::Relay, 1, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        state
            .install_revocation(&relay, root.public(), [3; 6], relation)
            .unwrap();
        assert!(state.flows.active_flow(key, 11).is_some());
        let access = PeeringRevocation::unsigned(relation, [3; 6], RevocationPurpose::Access, 1, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        state
            .install_revocation(&access, root.public(), [3; 6], relation)
            .unwrap();
        assert!(state.flows.active_flow(key, 11).is_none());
    }

    #[test]
    fn relation_revocation_clears_runtime_but_keeps_local_configuration() {
        let root = Identity::generate().unwrap();
        let issuer = Identity::generate().unwrap();
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let mut state = EnforcementState::default();
        let fixed: SocketAddr = "127.0.0.1:9".parse().unwrap();
        state.endpoints.set_fixed(relation, 0, fixed).unwrap();
        state.relation_dht_bindings.insert(
            relation,
            super::super::endpoints::RelationDhtBinding {
                ipv4_socket: Some(0),
                ipv6_socket: None,
                mode: bee_core::management::DhtMode::Lookup,
                key_file: PathBuf::from("relation-discovery.key"),
                key_generation: 1,
                bootstrap: vec!["127.0.0.1:53".to_owned()],
            },
        );
        state.issuer_delegations.insert(
            relation,
            PeeringIssuerDelegation::sign(
                &root,
                [3; 6],
                relation,
                issuer.public(),
                bee_core::peering::authorization::DELEGATION_PURPOSE_ACCESS,
                0,
                100,
            )
            .unwrap(),
        );
        state
            .install_credential(credential(&root, relation, 1, 30), 11)
            .unwrap();
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: [1; 32],
            target: [2; 32],
            initiator_address: "10.0.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 12000,
            destination_port: 443,
        };
        let key = PeeringFlowKey::from_request(&request);
        state
            .flows
            .authorize_new(
                key,
                bee_core::management::RuleId::try_from([1; 16]).unwrap(),
                1,
                1,
                30,
                30,
                false,
                10,
            )
            .unwrap();
        let revocation = PeeringRevocation::unsigned(relation, [3; 6], RevocationPurpose::Relation, 2, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        state
            .install_revocation(&revocation, root.public(), [3; 6], relation)
            .unwrap();
        assert!(state.credentials.is_empty());
        assert!(state.flows.is_empty());
        assert_eq!(
            state.endpoints.fixed(relation),
            vec![(0, fixed)],
            "local bootstrap configuration must survive revocation"
        );
        assert!(
            state.relation_dht_bindings.contains_key(&relation),
            "local DHT binding must survive revocation"
        );
        assert!(
            state.issuer_delegations.contains_key(&relation),
            "local signing delegation must survive revocation"
        );
    }

    #[test]
    fn expired_credentials_are_removed_on_installation() {
        let root = Identity::generate().unwrap();
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let mut state = EnforcementState::default();
        state
            .install_credential(credential(&root, relation, 1, 20), 11)
            .unwrap();
        state
            .install_credential(credential(&root, relation, 2, 30), 20)
            .unwrap();
        assert_eq!(state.credentials.len(), 1);
        assert_eq!(state.credentials.values().next().unwrap().policy_version, 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_flow_crosses_credential_expiry_without_reviving_gaps() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-continuous");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let local = node.id();
        let remote = [7; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: false,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [4; 16].try_into().unwrap(),
                relation,
                direction: AccessDirection::LocalToRemote,
                effect: Effect::Allow,
                subject: PeeringMemberSelector::Fixed(local),
                target: PeeringMemberSelector::Fixed(remote),
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::ANY,
                version: 1,
                valid_until: wall + 300,
                expected_op: gov::OpId::NONE,
            }),
        );
        let request = |source_port| AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: local,
            target: remote,
            initiator_address: "10.0.0.1".parse().unwrap(),
            target_address: "10.2.0.1".parse().unwrap(),
            protocol: 6,
            source_port,
            destination_port: 443,
        };
        let install = |node: &mut Node, source_port: u16, version: u64, expires: u64| {
            let credential =
                PeeringAccessCredential::new(relation, [2; 6], &request(source_port), 1, version, wall - 1, expires)
                    .unwrap()
                    .sign(&remote_root)
                    .unwrap();
            node.install_peering_access_credential(
                &credential.encode().unwrap(),
                [2; 6],
                relation,
                remote_root.public(),
                wall,
            )
            .unwrap();
        };
        let packet = |source_port: u16, flags: u8| {
            let mut packet = vec![0u8; 40];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&40u16.to_be_bytes());
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
            packet[16..20].copy_from_slice(&[10, 2, 0, 1]);
            packet[20..22].copy_from_slice(&source_port.to_be_bytes());
            packet[22..24].copy_from_slice(&443u16.to_be_bytes());
            packet[32] = 0x50;
            packet[33] = flags;
            packet
        };
        let session = super::super::ForwardingSession { remote };
        install(&mut node, 12000, 1, wall + 100);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12000, 0x02), wall)
                .is_ok()
        );
        install(&mut node, 12000, 2, wall + 150);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12000, 0x10), wall + 90)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12000, 0x10), wall + 110)
                .is_ok()
        );
        install(&mut node, 12001, 1, wall + 100);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12001, 0x02), wall)
                .is_ok()
        );
        install(&mut node, 12001, 2, wall + 200);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12001, 0x10), wall + 111)
                .is_err()
        );
        install(&mut node, 12001, 3, wall + 210);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12001, 0x10), wall + 112)
                .is_err()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(12001, 0x02), wall + 112)
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn node_enforces_both_directions_and_invalidates_old_flows() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-access");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let floor_path = dir.path().join("peering.floor");
        node.attach_peering_floor_file(&floor_path).unwrap();
        let local = node.id();
        let remote_a = [7; 32];
        let remote_b = [8; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let parents = match &action {
                Action::PutPeeringAccessRule(rule) if rule.expected_op != gov::OpId::NONE => vec![rule.expected_op],
                _ => Vec::new(),
            };
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents,
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            }),
        );
        let make_rule = |id, direction, effect, subject, target| PeeringAccessRule {
            rule: [id; 16].try_into().unwrap(),
            relation,
            direction,
            effect,
            subject: PeeringMemberSelector::Fixed(subject),
            target: PeeringMemberSelector::Fixed(target),
            source: None,
            destination: None,
            protocol: 6,
            source_ports: PortRange::ANY,
            destination_ports: PortRange::ANY,
            version: 1,
            valid_until: wall + 200,
            expected_op: gov::OpId::NONE,
        };
        apply(
            &mut node,
            Action::PutPeeringAccessRule(make_rule(
                1,
                AccessDirection::RemoteToLocal,
                Effect::Deny,
                remote_a,
                local,
            )),
        );
        let mut allowed = make_rule(2, AccessDirection::RemoteToLocal, Effect::Allow, remote_b, local);
        allowed.subject = PeeringMemberSelector::Dynamic {
            group: Some(7),
            include_future: true,
        };
        apply(&mut node, Action::PutPeeringAccessRule(allowed.clone()));
        apply(
            &mut node,
            Action::PutPeeringAccessRule(make_rule(
                3,
                AccessDirection::LocalToRemote,
                Effect::Deny,
                local,
                remote_b,
            )),
        );
        let request = |initiator, target, source, destination, source_port, destination_port| AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator,
            target,
            initiator_address: source,
            target_address: destination,
            protocol: 6,
            source_port,
            destination_port,
        };
        let source = "10.2.0.1".parse().unwrap();
        let destination = "10.1.0.1".parse().unwrap();
        for request in [
            request(remote_a, local, source, destination, 12000, 443),
            request(remote_b, local, source, destination, 12000, 443),
            request(local, remote_b, destination, source, 443, 12000),
        ] {
            let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, wall - 1, wall + 100)
                .unwrap()
                .with_subject_group((request.initiator == remote_b).then_some(7))
                .unwrap()
                .sign(&remote_root)
                .unwrap();
            node.install_peering_access_credential(
                &credential.encode().unwrap(),
                [2; 6],
                relation,
                remote_root.public(),
                wall,
            )
            .unwrap();
        }
        let packet = |reverse: bool, flags| {
            let mut packet = vec![0u8; 40];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&40u16.to_be_bytes());
            packet[9] = 6;
            let (src, dst, sport, dport) = if reverse {
                ([10, 1, 0, 1], [10, 2, 0, 1], 443u16, 12000u16)
            } else {
                ([10, 2, 0, 1], [10, 1, 0, 1], 12000u16, 443u16)
            };
            packet[12..16].copy_from_slice(&src);
            packet[16..20].copy_from_slice(&dst);
            packet[20..22].copy_from_slice(&sport.to_be_bytes());
            packet[22..24].copy_from_slice(&dport.to_be_bytes());
            packet[32] = 0x50;
            packet[33] = flags;
            packet
        };
        let mut session = super::super::ForwardingSession { remote: remote_a };
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_err()
        );
        session.remote = remote_b;
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 2), wall)
                .is_err()
        );
        let conflicting = PeeringAccessCredential::new(
            relation,
            [2; 6],
            &request(remote_b, local, source, destination, 12000, 443),
            1,
            1,
            wall - 1,
            wall + 100,
        )
        .unwrap()
        .sign(&remote_root)
        .unwrap();
        node.install_peering_access_credential(
            &conflicting.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall,
        )
        .unwrap();
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_err()
        );
        node.peering
            .enforcement
            .remove_credential(&conflicting.digest().unwrap());
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 0x12), wall)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 2), wall)
                .is_err()
        );
        let newer = PeeringAccessCredential::new(
            relation,
            [2; 6],
            &request(remote_b, local, source, destination, 12000, 443),
            1,
            2,
            wall - 1,
            wall + 100,
        )
        .unwrap()
        .with_subject_group(Some(7))
        .unwrap()
        .sign(&remote_root)
        .unwrap();
        node.install_peering_access_credential(&newer.encode().unwrap(), [2; 6], relation, remote_root.public(), wall)
            .unwrap();
        // 凭据续签与同等许可的规则版本更新都不得中断仍然有效的流。
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 0x10), wall)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_ok()
        );
        let mut updated = allowed;
        updated.expected_op = node
            .management_state()
            .unwrap()
            .peering_access_rule(&updated.rule)
            .unwrap()
            .op;
        updated.version = 2;
        apply(&mut node, Action::PutPeeringAccessRule(updated));
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 0x10), wall)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_ok()
        );
        let mut denied = make_rule(4, AccessDirection::RemoteToLocal, Effect::Deny, remote_b, local);
        denied.version = 2;
        apply(&mut node, Action::PutPeeringAccessRule(denied));
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &packet(false, 2), wall)
                .is_err()
        );
        let revoke = PeeringRevocation::unsigned(relation, [2; 6], RevocationPurpose::Access, 1, 2)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_revocation(&revoke.encode(), remote_root.public(), [2; 6], relation)
            .unwrap();
        let restored = PeeringAuthorizationFloor::load(&floor_path).unwrap();
        assert!(!restored.permits(relation, [2; 6], RevocationPurpose::Access, 1, 1));
        assert!(!restored.permits(relation, [2; 6], RevocationPurpose::Access, 1, 2));
        assert!(restored.permits(relation, [2; 6], RevocationPurpose::Access, 1, 3));
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 0x10), wall)
                .is_err()
        );
        let status = node.peering_relation_status(wall, 0);
        assert_eq!(status.len(), 1);
        assert!(status[0].active);
        assert_eq!(status[0].discovery.state, "policy_missing");
        assert!(status[0].missing.contains(&"path_unavailable".to_owned()));

        apply(
            &mut node,
            Action::PutPeeringRelayPolicy(gov::PeeringRelayPolicy {
                relation,
                role: gov::RelayPolicyRole::Provide,
                version: 1,
                members: PeeringMemberSelector::Dynamic {
                    group: None,
                    include_future: true,
                },
                providers: PeeringMemberSelector::Fixed(local),
                max_circuits: 4,
                max_pending: 2,
                max_queued_bytes: 4096,
                max_bytes_per_sec: 4096,
                valid_until: wall + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringResources(gov::PeeringResourcesPolicy {
                relation,
                version: 1,
                access_forward: true,
                relay_forward: true,
                max_sessions: 4,
                max_circuits: 7,
                max_pending: 3,
                max_queued_bytes: 8192,
                max_bytes_per_sec: 8192,
                valid_until: wall + 200,
                expected_op: gov::OpId::NONE,
                enabled: true,
            }),
        );
        let holder = Identity::generate().unwrap();
        let relay_credential =
            RelayCredential::new(relation, [2; 6], local, &holder, 1, 1, 4, 2, 2048, wall - 1, wall + 100)
                .unwrap()
                .sign(&remote_root)
                .unwrap();
        let nonce = [9; 32];
        let proof = relay_credential.prove(&holder, &nonce, wall).unwrap();
        let registration = RelayRegistration {
            credential: relay_credential.clone(),
            nonce,
            proof,
        };
        node.install_peering_relay_registration(&registration, &remote_root.public(), [2; 6], relation, wall)
            .unwrap();
        assert!(
            node.peering
                .enforcement
                .registry
                .lookup(relay_credential.relay_id, wall)
                .is_some()
        );
        let oversized = RelayCredential::new(relation, [2; 6], local, &holder, 1, 1, 9, 2, 2048, wall - 1, wall + 100)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        let nonce = [8; 32];
        let proof = oversized.prove(&holder, &nonce, wall).unwrap();
        assert!(
            node.install_peering_relay_registration(
                &RelayRegistration {
                    credential: oversized,
                    nonce,
                    proof
                },
                &remote_root.public(),
                [2; 6],
                relation,
                wall,
            )
            .is_err()
        );
        let status = node.peering_relation_status(wall, 0);
        assert!(status[0].relay.approved);
    }

    #[test]
    fn purpose_status_distinguishes_relation_and_policy_failures() {
        let mut relation = bee_core::management::PeeringRelation {
            remote_network: [3; 6],
            remote_root: [4; 32],
            generation: 1,
            not_before: 10,
            expires: 40,
            expected_op: bee_core::management::OpId::NONE,
            enabled: true,
        };
        assert_eq!(purpose_status(&relation, None, 20).state, "policy_missing");
        assert_eq!(
            purpose_status(&relation, Some((false, 1, 30, 0)), 20).state,
            "policy_disabled"
        );
        assert_eq!(
            purpose_status(&relation, Some((true, 1, 20, 0)), 20).state,
            "policy_expired"
        );
        assert!(purpose_status(&relation, Some((true, 1, 30, 2)), 20).approved);
        assert_eq!(purpose_status(&relation, None, 40).state, "relation_expired");
        relation.enabled = false;
        assert_eq!(purpose_status(&relation, None, 20).state, "relation_revoked");
    }

    #[test]
    fn gateway_only_reports_missing_relay_material() {
        let missing = missing_reasons(0, false, true, true, false, false, true);
        assert!(missing.contains(&"member_session".to_owned()));
        assert!(missing.contains(&"peer_access_credential".to_owned()));
        assert!(missing.contains(&"privacy_relay_credential".to_owned()));
        assert!(missing.contains(&"relay_registration".to_owned()));
        assert!(!missing.contains(&"path_unavailable".to_owned()));
        let missing = missing_reasons(0, false, false, false, false, false, false);
        assert!(missing.contains(&"path_unavailable".to_owned()));
        assert!(!missing.contains(&"relay_registration".to_owned()));
    }

    #[test]
    fn relay_channels_are_ephemeral_and_revoked_by_relation() {
        let root = Identity::generate().unwrap();
        let relation = PeeringRelationId::from_bytes([4; 32]).unwrap();
        let mut state = EnforcementState::default();
        let mut endpoints = Vec::new();
        for n in 1..=2 {
            let key = RelaySessionKey::new([n; 16], 1).unwrap();
            state
                .channels
                .register_session(
                    RelaySession {
                        key,
                        relay_id: RelayId::from_bytes([n; 16]).unwrap(),
                        relation,
                        max_circuits: 2,
                        max_pending: 1,
                        max_bytes_per_sec: 1024,
                        expires: 30,
                    },
                    11,
                )
                .unwrap();
            endpoints.push(RelayEndpoint {
                session: key,
                circuit: state.channels.allocate_circuit(key, 11).unwrap(),
            });
        }
        state
            .channels
            .bind_channel(relation, endpoints[0], endpoints[1], 25, 11, &RelayQuota::default())
            .unwrap();
        assert_eq!(state.channels.channel_count(), 1);
        assert_eq!(EnforcementState::default().channels.channel_count(), 0);
        let revoke = PeeringRevocation::unsigned(relation, [3; 6], RevocationPurpose::Relay, 1, 1)
            .unwrap()
            .sign(&root)
            .unwrap();
        state
            .install_revocation(&revoke, root.public(), [3; 6], relation)
            .unwrap();
        assert_eq!(state.channels.channel_count(), 0);
        assert_eq!(state.channels.session_count(), 0);
    }

    #[cfg(target_os = "linux")]
    fn ipv4_tcp(source: [u8; 4], destination: [u8; 4], source_port: u16, destination_port: u16, flags: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet
    }

    #[cfg(target_os = "linux")]
    fn ipv4_icmp_echo(source: [u8; 4], destination: [u8; 4], request: bool, identifier: u16, sequence: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20] = if request { 8 } else { 0 };
        packet[24..26].copy_from_slice(&identifier.to_be_bytes());
        packet[26..28].copy_from_slice(&sequence.to_be_bytes());
        packet
    }

    #[cfg(target_os = "linux")]
    fn ipv4_icmp_error(source: [u8; 4], destination: [u8; 4], quoted: &[u8], kind: u8, code: u8) -> Vec<u8> {
        let len = 20 + 8 + quoted.len();
        let mut packet = vec![0u8; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20] = kind;
        packet[21] = code;
        packet[28..].copy_from_slice(quoted);
        packet
    }

    #[cfg(target_os = "linux")]
    fn ipv4_udp(source: [u8; 4], destination: [u8; 4], source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        packet
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relation_flow_requires_verified_member_group_not_rule_fallback() {
        use bee_core::{
            management::{self as gov, Action, DISCOVERY_FIELD_MEMBERS, Effect, Op, OpId, OperationClaims, PERMANENT},
            peering::{
                authorization::{
                    AccessDirection, AccessRequest, PeeringAccessRule, PeeringFlowKey, PeeringMemberSelector,
                    PeeringPurpose, PortRange,
                },
                discovery::{DirectoryCacheKey, DirectoryMember, DirectoryRecord},
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-group");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let local = node.id();
        let remote = [8; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 400,
                expected_op: OpId::NONE,
                enabled: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [1; 16].try_into().unwrap(),
                relation,
                direction: AccessDirection::LocalToRemote,
                effect: Effect::Allow,
                subject: PeeringMemberSelector::Fixed(local),
                target: PeeringMemberSelector::Dynamic {
                    group: Some(7),
                    include_future: true,
                },
                source: None,
                destination: None,
                protocol: 6,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::ANY,
                version: 1,
                valid_until: wall + 350,
                expected_op: OpId::NONE,
            }),
        );
        let source = "10.2.0.1".parse().unwrap();
        let destination = "10.1.0.1".parse().unwrap();
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: local,
            target: remote,
            initiator_address: source,
            target_address: destination,
            protocol: 6,
            source_port: 30000,
            destination_port: 443,
        };
        let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, wall - 1, wall + 280)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_access_credential(
            &credential.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall,
        )
        .unwrap();
        let key = {
            let state = node.management_state().unwrap();
            let relation_op = state.peering_relation(&relation.bytes()).unwrap().op;
            let policy_op = state
                .peering_discovery(&relation.bytes())
                .map_or(OpId::NONE, |entry| entry.op);
            DirectoryCacheKey {
                relation,
                relation_generation: 1,
                relation_op,
                requester: local,
                purpose: PeeringPurpose::Discovery,
                policy_op,
            }
        };
        let record = DirectoryRecord {
            relation,
            publisher_network: [2; 6],
            requester: local,
            requester_identity: bee_core::peering::authorization::PeeringSubject::Member(local),
            version: 1,
            fields: DISCOVERY_FIELD_MEMBERS,
            members: vec![DirectoryMember {
                node: remote,
                subject: bee_core::peering::authorization::PeeringSubject::Member(remote),
                group: Some(7),
                addresses: vec![destination],
                services: Vec::new(),
            }],
            services: Vec::new(),
            candidates: Vec::new(),
            not_before: wall - 1,
            expires: wall + 5,
            issuer: [0; 32],
            delegation: None,
            signature: [0; 64],
        };
        node.peering
            .enforcement
            .directory
            .insert(key, Some(record), wall + 5, wall)
            .unwrap();
        let session = super::super::ForwardingSession { remote };
        let packet = ipv4_tcp([10, 2, 0, 1], [10, 1, 0, 1], 30000, 443, 0x02);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet, wall)
                .is_ok()
        );
        // 目录记录过期后，规则要求的组不能作为成员资格事实；已建立的流同样按当前事实拒绝。
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet, wall + 6)
                .is_err()
        );
        assert!(
            node.peering
                .enforcement
                .flows
                .active_flow(PeeringFlowKey::from_request(&request), wall + 6)
                .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_reply_window_and_expired_flow_cannot_revive() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OpId, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-udp-window");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let local = node.id();
        let remote = [8; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 400,
                expected_op: OpId::NONE,
                enabled: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [1; 16].try_into().unwrap(),
                relation,
                direction: AccessDirection::LocalToRemote,
                effect: Effect::Allow,
                subject: PeeringMemberSelector::Fixed(local),
                target: PeeringMemberSelector::Fixed(remote),
                source: None,
                destination: None,
                protocol: 17,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::ANY,
                version: 1,
                valid_until: wall + 350,
                expected_op: OpId::NONE,
            }),
        );
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: local,
            target: remote,
            initiator_address: "10.2.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 17,
            source_port: 30000,
            destination_port: 53,
        };
        let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, wall - 1, wall + 200)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_access_credential(
            &credential.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall,
        )
        .unwrap();
        let session = super::super::ForwardingSession { remote };
        let forward = ipv4_udp([10, 2, 0, 1], [10, 1, 0, 1], 30000, 53);
        let reverse = ipv4_udp([10, 1, 0, 1], [10, 2, 0, 1], 53, 30000);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &forward, wall)
                .is_ok()
        );
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &reverse, wall + 10)
                .is_ok()
        );
        let newer = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 2, wall - 1, wall + 280)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_access_credential(
            &newer.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall + 61,
        )
        .unwrap();
        // 回复窗口到期后，不能被反向流量或新凭据复活为合法回包。
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &reverse, wall + 61)
                .is_err()
        );
        // 正向流量按当前规则与凭据重新建立新的业务关联。
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &forward, wall + 61)
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn icmp_errors_require_active_flow_and_never_create_or_extend_flows() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OpId, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringFlowKey, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-icmp-error");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let local = node.id();
        let remote = [8; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 400,
                expected_op: OpId::NONE,
                enabled: true,
            }),
        );
        let rule = |id: [u8; 16], effect: Effect, version: u64| PeeringAccessRule {
            rule: id.try_into().unwrap(),
            relation,
            direction: AccessDirection::LocalToRemote,
            effect,
            subject: PeeringMemberSelector::Fixed(local),
            target: PeeringMemberSelector::Fixed(remote),
            source: None,
            destination: None,
            protocol: 6,
            source_ports: PortRange::ANY,
            destination_ports: PortRange::ANY,
            version,
            valid_until: wall + 350,
            expected_op: OpId::NONE,
        };
        apply(&mut node, Action::PutPeeringAccessRule(rule([1; 16], Effect::Allow, 1)));
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: local,
            target: remote,
            initiator_address: "10.2.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 6,
            source_port: 30000,
            destination_port: 443,
        };
        let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, wall - 1, wall + 200)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_access_credential(
            &credential.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall,
        )
        .unwrap();
        let session = super::super::ForwardingSession { remote };
        let syn = ipv4_tcp([10, 2, 0, 1], [10, 1, 0, 1], 30000, 443, 0x02);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &syn, wall)
                .is_ok()
        );
        let key = PeeringFlowKey::from_request(&request);
        let before = node.peering.enforcement.flows.active_flow(key, wall).unwrap();
        let error = ipv4_icmp_error([10, 1, 0, 1], [10, 2, 0, 1], &syn, 3, 3);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &error, wall + 1)
                .is_ok()
        );
        let after = node.peering.enforcement.flows.active_flow(key, wall + 1).unwrap();
        assert_eq!(before.expires, after.expires);
        assert_eq!(before.association_expires, after.association_expires);

        let unrelated = ipv4_tcp([10, 2, 0, 1], [10, 1, 0, 1], 30001, 443, 0x02);
        let unmatched = ipv4_icmp_error([10, 1, 0, 1], [10, 2, 0, 1], &unrelated, 3, 3);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &unmatched, wall + 1)
                .is_err()
        );
        let flipped = ipv4_icmp_error([10, 2, 0, 1], [10, 1, 0, 1], &syn, 3, 3);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &flipped, wall + 1)
                .is_err()
        );
        apply(&mut node, Action::PutPeeringAccessRule(rule([2; 16], Effect::Deny, 2)));
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &error, wall + 2)
                .is_err()
        );
        assert!(node.peering.enforcement.flows.active_flow(key, wall + 2).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn icmp_echo_correlates_identifier_and_sequence_without_extending_window() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OpId, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringFlowKey, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-icmp-echo");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], root, _) = super::super::test_support::setup_with_roots(
            dir.path(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        );
        let local = node.id();
        let remote = [8; 32];
        let wall = super::super::test_support::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let apply = |node: &mut Node, action| {
            let state = std::sync::Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
            let op = Op::signed(
                &root,
                OperationClaims {
                    network: [1; 6],
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(
            &mut node,
            Action::AddMember(gov::AddMember {
                group: None,
                node: local,
                expires: PERMANENT,
                relay: true,
                data: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: wall - 1,
                expires: wall + 400,
                expected_op: OpId::NONE,
                enabled: true,
            }),
        );
        apply(
            &mut node,
            Action::PutPeeringAccessRule(PeeringAccessRule {
                rule: [1; 16].try_into().unwrap(),
                relation,
                direction: AccessDirection::LocalToRemote,
                effect: Effect::Allow,
                subject: PeeringMemberSelector::Fixed(local),
                target: PeeringMemberSelector::Fixed(remote),
                source: None,
                destination: None,
                protocol: 1,
                source_ports: PortRange::ANY,
                destination_ports: PortRange::ANY,
                version: 1,
                valid_until: wall + 350,
                expected_op: OpId::NONE,
            }),
        );
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: local,
            target: remote,
            initiator_address: "10.2.0.1".parse().unwrap(),
            target_address: "10.1.0.1".parse().unwrap(),
            protocol: 1,
            source_port: 0,
            destination_port: 0,
        };
        let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, wall - 1, wall + 200)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        node.install_peering_access_credential(
            &credential.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            wall,
        )
        .unwrap();
        let session = super::super::ForwardingSession { remote };
        let request_packet = ipv4_icmp_echo([10, 2, 0, 1], [10, 1, 0, 1], true, 0x1234, 7);
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &request_packet, wall)
                .is_ok()
        );
        let key = PeeringFlowKey {
            relation,
            initiator: local,
            target: remote,
            source: "10.2.0.1".parse().unwrap(),
            destination: "10.1.0.1".parse().unwrap(),
            protocol: 1,
            source_port: 0,
            destination_port: 0,
            echo: Some((0x1234, 7)),
        };
        let before = node.peering.enforcement.flows.active_flow(key, wall).unwrap();
        let reply = ipv4_icmp_echo([10, 1, 0, 1], [10, 2, 0, 1], false, 0x1234, 7);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &reply, wall + 1)
                .is_ok()
        );
        let after = node.peering.enforcement.flows.active_flow(key, wall + 1).unwrap();
        assert_eq!(before.association_expires, after.association_expires);
        let wrong_sequence = ipv4_icmp_echo([10, 1, 0, 1], [10, 2, 0, 1], false, 0x1234, 8);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &wrong_sequence, wall + 1)
                .is_err()
        );
        let reverse_request = ipv4_icmp_echo([10, 1, 0, 1], [10, 2, 0, 1], true, 0x1234, 7);
        assert!(
            node.peering_authorize_relation(relation, session, local, false, &reverse_request, wall + 1)
                .is_err()
        );
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 直连关系会话的最终投递授权；平台适配层只负责实际写入目标 TUN。
    pub(crate) fn peering_authorize_relation_delivery(
        &mut self,
        relation: PeeringRelationId,
        peer: bee_core::NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        use bee_core::packet::PacketView;
        let ip = PacketView::parse(packet)?;
        let transport = ip.tun_transport()?;
        self.peering_relation_target_tun_fits(packet)?;
        if !self.peering_relation_owns_address(ip.destination(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        let forwarding = super::ForwardingSession { remote: peer };
        self.authorize_relation_view(relation, forwarding, self.id(), false, ip, wall)?;
        self.check_packet_acl(peer, false, packet, Some(now))?;
        if ip.protocol() == 6 {
            let (_, destination_port) = transport
                .ports()
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberIngressDenied))?;
            if !self.service_external_tcp_allowed(destination_port, wall, now)? {
                return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
            }
        }
        Ok(())
    }

    /// 经隐私中继到达的最终成员报文授权；与直连路径使用相同的成员、管理 ACL 与服务规则。
    pub(crate) fn peering_authorize_privacy_delivery(
        &mut self,
        relation: PeeringRelationId,
        peer: bee_core::NodeId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        use bee_core::packet::PacketView;
        let ip = PacketView::parse(packet)?;
        let transport = ip.tun_transport()?;
        self.peering_relation_target_tun_fits(packet)?;
        if !self.peering_relation_owns_address(ip.destination(), wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        let active = self
            .management_state()
            .and_then(|state| state.peering_relation(&relation.bytes()))
            .is_some_and(|entry| entry.relation.active_at(wall));
        if !active || !self.privacy_member_eligible(self.id(), wall) || !self.privacy_member_eligible(peer, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringMemberIngressDenied));
        }
        self.check_management_access(peer, false, Some(now))?;
        self.check_packet_acl(peer, false, packet, Some(now))?;
        if ip.protocol() == 6 {
            let (_, destination_port) = transport
                .ports()
                .ok_or(Error::Rpc(RpcFailure::PeeringMemberIngressDenied))?;
            if !self.service_external_tcp_allowed(destination_port, wall, now)? {
                return Err(Error::Rpc(RpcFailure::ServiceAclDenied));
            }
        }
        Ok(())
    }

    /// 对一条已存在或正在建立的具体业务流重新核对当前授权：
    /// 一次选定凭据，按当前规则、真实主体组、撤销水位和上级期限计算可继续转发的截止时间。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peering_authorize_flow(
        &mut self,
        relation: PeeringRelationId,
        remote: bee_core::NodeId,
        local: bee_core::NodeId,
        canonical: bee_core::peering::authorization::AccessRequest,
        local_is_initiator: bool,
        generation: u64,
        local_network: bee_core::NetworkId,
        remote_network: bee_core::NetworkId,
        expires_cap: u64,
        wall: u64,
    ) -> Result<(bee_core::management::RuleId, u64, u64)> {
        use bee_core::peering::authorization::{AccessDirection, PeeringSubject, PeeringSubjectInfo};
        let directory_group = if local_is_initiator {
            self.peering_directory_member_group(relation, remote, wall).flatten()
        } else {
            None
        };
        let (credential_expires, credential_group, credential_subject, credential_target) = {
            let mut selected: Option<&PeeringAccessCredential> = None;
            for credential in self
                .peering
                .enforcement
                .credentials_for(relation, remote_network, generation)
            {
                if !credential.matches_request(&canonical, wall)
                    || credential.check_member_signer(remote).is_err()
                    || !self.peering.enforcement.floors.permits(
                        relation,
                        remote_network,
                        RevocationPurpose::Access,
                        credential.generation,
                        credential.policy_version,
                    )
                {
                    continue;
                }
                let better = selected.is_none_or(|current| {
                    (credential.generation, credential.policy_version, credential.expires)
                        > (current.generation, current.policy_version, current.expires)
                });
                if better {
                    selected = Some(credential);
                }
            }
            let Some(credential) = selected else {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            };
            let (expires, group, credential_version, subject, target) = (
                credential.expires,
                credential.subject_group,
                credential.policy_version,
                credential.subject_identity,
                credential.target_identity,
            );
            let conflicting = self
                .peering
                .enforcement
                .credentials_for(relation, remote_network, generation)
                .any(|other| {
                    other.policy_version == credential_version
                        && other.matches_request(&canonical, wall)
                        && other.check_member_signer(remote).is_ok()
                        && self.peering.enforcement.floors.permits(
                            relation,
                            remote_network,
                            RevocationPurpose::Access,
                            other.generation,
                            other.policy_version,
                        )
                        && (other.subject_group != group
                            || other.subject_identity != subject
                            || other.target_identity != target)
                });
            if conflicting {
                return Err(Error::Rpc(RpcFailure::PeeringDenied));
            }
            (expires, group, subject, target)
        };
        let (local_subject, remote_subject) = if local_is_initiator {
            (credential_subject, credential_target)
        } else {
            (credential_target, credential_subject)
        };
        if local_subject != PeeringSubject::Member(local)
            || remote_subject.id() != remote
            || local_subject.id() != canonical.initiator && local_is_initiator
            || remote_subject.id() != canonical.initiator && !local_is_initiator
            || local_subject.id() != canonical.target && !local_is_initiator
            || remote_subject.id() != canonical.target && local_is_initiator
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let remote_group = if !remote_subject.is_member() {
            None
        } else if local_is_initiator {
            directory_group
        } else {
            credential_group
        };
        let state = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PolicyUnavailable))?;
        let (epoch, head_sequence, head) = {
            let (sequence, head) = state.head();
            (state.epoch(), sequence, head)
        };
        let local_member_group = state
            .member(&local, wall)
            .filter(|member| member.data)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?
            .group
            .map(|group| group.get());
        let local_info = PeeringSubjectInfo {
            subject: local_subject,
            group: local_member_group,
            active: true,
        };
        let remote_info = PeeringSubjectInfo {
            subject: remote_subject,
            group: remote_group,
            active: true,
        };
        let (initiator, target) = if local_is_initiator {
            (&local_info, &remote_info)
        } else {
            (&remote_info, &local_info)
        };
        let mut policy_request = canonical;
        policy_request.direction = if local_is_initiator {
            AccessDirection::LocalToRemote
        } else {
            AccessDirection::RemoteToLocal
        };
        let decision_key = FlowDecisionKey {
            relation,
            request: policy_request,
            initiator_group: initiator.group,
            target_group: target.group,
            epoch,
            head_sequence,
            head,
        };
        let (rule, version, expires) = if let Some(cached) =
            self.peering.enforcement.cached_flow_decision(&decision_key, wall)
        {
            (cached.rule, cached.version, cached.expires)
        } else {
            let verdict = self.peering_authorize_access_request(relation, &policy_request, initiator, target, wall)?;
            self.peering.enforcement.remember_flow_decision(
                decision_key,
                CachedFlowDecision {
                    rule: verdict.rule,
                    version: verdict.version,
                    expires: verdict.rule_expires,
                },
                wall,
            );
            (verdict.rule, verdict.version, verdict.rule_expires)
        };
        if !self.peering.enforcement.floors.permits(
            relation,
            local_network,
            RevocationPurpose::Access,
            generation,
            version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        Ok((rule, version, expires.min(credential_expires).min(expires_cap)))
    }

    pub(crate) fn peering_authorize_relation(
        &mut self,
        relation: PeeringRelationId,
        session: super::ForwardingSession,
        local: bee_core::NodeId,
        outbound: bool,
        packet: &[u8],
        wall: u64,
    ) -> Result<(Option<PeeringRelationId>, Option<PeeringFlowKey>)> {
        let denied = if outbound {
            RpcFailure::PeeringMemberEgressDenied
        } else {
            RpcFailure::PeeringMemberIngressDenied
        };
        let ip = bee_core::packet::PacketView::parse(packet).map_err(|_| Error::Rpc(denied))?;
        self.authorize_relation_view(relation, session, local, outbound, ip, wall)
    }

    fn authorize_relation_view(
        &mut self,
        relation: PeeringRelationId,
        session: super::ForwardingSession,
        local: bee_core::NodeId,
        outbound: bool,
        ip: bee_core::packet::PacketView<'_>,
        wall: u64,
    ) -> Result<(Option<PeeringRelationId>, Option<PeeringFlowKey>)> {
        use bee_core::{
            packet::parse_quoted_transport,
            peering::authorization::{
                AccessDirection, AccessRequest, PEERING_ICMP_REPLY_WINDOW_SECS, PEERING_TCP_CLOSING_GRACE_SECS,
                PEERING_UDP_REPLY_WINDOW_SECS, PROTOCOL_ICMP, PROTOCOL_ICMPV6, PROTOCOL_TCP, PROTOCOL_UDP,
                PeeringFlowKey,
            },
        };
        let denied = if outbound {
            RpcFailure::PeeringMemberEgressDenied
        } else {
            RpcFailure::PeeringMemberIngressDenied
        };
        let transport = ip.firewall_related_transport().ok_or(Error::Rpc(denied))?;
        let protocol = transport.protocol();
        let echo = transport.echo();
        let icmp_quote = if matches!(protocol, PROTOCOL_ICMP | PROTOCOL_ICMPV6) && echo.is_none() {
            Some(transport.icmp_quote().map_err(|_| Error::Rpc(denied))?)
        } else {
            None
        };
        let (generation, remote_network, local_network, expires_cap) = {
            let state = self.management_state().ok_or(Error::Rpc(denied))?;
            let Some(relation_entry) = state.peering_relation(&relation.bytes()) else {
                self.peering.enforcement.flows.remove_relation(relation);
                return Err(Error::Rpc(denied));
            };
            if !relation_entry.relation.active_at(wall) {
                self.peering.enforcement.flows.remove_relation(relation);
                return Err(Error::Rpc(denied));
            }
            let member = state
                .member(&local, wall)
                .filter(|member| member.data)
                .ok_or(Error::Rpc(denied))?;
            let mut expires_cap = relation_entry.relation.expires.min(member.expires);
            if let Some(resources) = state.peering_resources(&relation.bytes()) {
                let policy = &resources.policy;
                if !policy.enabled || policy.valid_until <= wall {
                    self.peering.enforcement.flows.remove_relation(relation);
                    return Err(Error::Rpc(denied));
                }
                expires_cap = expires_cap.min(policy.valid_until);
            }
            (
                relation_entry.relation.generation,
                relation_entry.relation.remote_network,
                state.network(),
                expires_cap,
            )
        };
        if let Some(quote) = icmp_quote {
            let quoted = parse_quoted_transport(quote).map_err(|_| Error::Rpc(denied))?;
            if quoted.source.is_ipv4() != ip.source().is_ipv4()
                || ip.source() != quoted.destination
                || ip.destination() != quoted.source
            {
                return Err(Error::Rpc(denied));
            }
            let (initiator, target, local_is_initiator) = if outbound {
                (session.remote, local, false)
            } else {
                (local, session.remote, true)
            };
            let key = PeeringFlowKey {
                relation,
                initiator,
                target,
                source: quoted.source,
                destination: quoted.destination,
                protocol: quoted.protocol,
                source_port: quoted.source_port,
                destination_port: quoted.destination_port,
                echo: quoted.echo,
            };
            let Some(active) = self.peering.enforcement.flows.active_flow(key, wall) else {
                return Err(Error::Rpc(denied));
            };
            if active.generation != generation {
                self.peering.enforcement.flows.remove(key);
                return Err(Error::Rpc(denied));
            }
            let canonical = AccessRequest {
                relation,
                direction: AccessDirection::LocalToRemote,
                initiator,
                target,
                initiator_address: quoted.source,
                target_address: quoted.destination,
                protocol: quoted.protocol,
                source_port: quoted.source_port,
                destination_port: quoted.destination_port,
            };
            if let Err(error) = self.peering_authorize_flow(
                relation,
                session.remote,
                local,
                canonical,
                local_is_initiator,
                generation,
                local_network,
                remote_network,
                expires_cap,
                wall,
            ) {
                if matches!(error, Error::Rpc(RpcFailure::PeeringRevoked)) {
                    self.peering.enforcement.flows.remove_relation(relation);
                } else {
                    self.peering.enforcement.flows.remove(key);
                }
                return Err(Error::Rpc(denied));
            }
            // 关联的 ICMP 差错只匹配已允许流作为回复，不创建新流或延长原关联期限。
            return Ok((Some(relation), None));
        }
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        let (initiation, closing) = match protocol {
            PROTOCOL_TCP => {
                let flags = transport.tcp().ok_or(Error::Rpc(denied))?.flags;
                (
                    flags & 0x02 != 0 && flags & 0x10 == 0 && flags & 0x04 == 0,
                    flags & 0x05 != 0,
                )
            }
            PROTOCOL_UDP => (false, false),
            PROTOCOL_ICMP | PROTOCOL_ICMPV6 => (echo.ok_or(Error::Rpc(denied))?.request, false),
            _ => return Err(Error::Rpc(denied)),
        };
        let request = AccessRequest {
            relation,
            direction: if outbound {
                AccessDirection::LocalToRemote
            } else {
                AccessDirection::RemoteToLocal
            },
            initiator: if outbound { local } else { session.remote },
            target: if outbound { session.remote } else { local },
            initiator_address: ip.source(),
            target_address: ip.destination(),
            protocol,
            source_port,
            destination_port,
        };
        let key = PeeringFlowKey::from_request(&request).with_echo(echo.map(|echo| (echo.identifier, echo.sequence)));
        let mut existing = self
            .peering
            .enforcement
            .flows
            .active_flow(key, wall)
            .map(|entry| (key, entry, false))
            .or_else(|| {
                self.peering
                    .enforcement
                    .flows
                    .active_flow(key.reverse(), wall)
                    .map(|entry| (key.reverse(), entry, true))
            });
        // 已进入关闭收尾的 TCP 流遇到新的 SYN 视为元组复用，按当前许可重新建立关联。
        if let Some((original, active, false)) = existing
            && protocol == PROTOCOL_TCP
            && initiation
            && active.closing
        {
            self.peering.enforcement.flows.remove(original);
            existing = None;
        }
        let (
            mut canonical,
            original_key,
            local_is_initiator,
            existing_closing,
            existing_association_expires,
            is_new,
            is_reply,
        ) = if let Some((original, active, reverse)) = existing {
            if reverse && initiation {
                return Err(Error::Rpc(denied));
            }
            if active.generation != generation {
                self.peering.enforcement.flows.remove(original);
                return Err(Error::Rpc(denied));
            }
            let mut canonical = request;
            canonical.initiator = original.initiator;
            canonical.target = original.target;
            canonical.initiator_address = original.source;
            canonical.target_address = original.destination;
            canonical.source_port = original.source_port;
            canonical.destination_port = original.destination_port;
            (
                canonical,
                Some(original),
                original.initiator == local,
                active.closing,
                active.association_expires,
                false,
                reverse,
            )
        } else {
            let can_start = match protocol {
                PROTOCOL_TCP => initiation,
                PROTOCOL_UDP => true,
                PROTOCOL_ICMP | PROTOCOL_ICMPV6 => echo.is_some_and(|echo| echo.request),
                _ => false,
            };
            if !can_start {
                return Err(Error::Rpc(denied));
            }
            (request, None, outbound, false, 0, true, false)
        };
        canonical.direction = AccessDirection::LocalToRemote;
        let (rule, version, expires) = match self.peering_authorize_flow(
            relation,
            session.remote,
            local,
            canonical,
            local_is_initiator,
            generation,
            local_network,
            remote_network,
            expires_cap,
            wall,
        ) {
            Ok(decision) => decision,
            Err(error) => {
                if matches!(error, Error::Rpc(RpcFailure::PeeringRevoked)) {
                    self.peering.enforcement.flows.remove_relation(relation);
                } else if let Some(original) = original_key {
                    self.peering.enforcement.flows.remove(original);
                }
                return Err(Error::Rpc(denied));
            }
        };
        let (association_expires, closing_now) = match protocol {
            PROTOCOL_TCP => {
                if existing_closing {
                    (existing_association_expires.min(expires), true)
                } else if closing {
                    (expires.min(wall.saturating_add(PEERING_TCP_CLOSING_GRACE_SECS)), true)
                } else if original_key.is_some() {
                    (existing_association_expires.min(expires_cap), false)
                } else {
                    (expires_cap, false)
                }
            }
            PROTOCOL_UDP => {
                if is_reply {
                    (existing_association_expires.min(expires), false)
                } else {
                    (expires.min(wall.saturating_add(PEERING_UDP_REPLY_WINDOW_SECS)), false)
                }
            }
            PROTOCOL_ICMP | PROTOCOL_ICMPV6 => {
                if is_reply {
                    (existing_association_expires.min(expires), false)
                } else {
                    (expires.min(wall.saturating_add(PEERING_ICMP_REPLY_WINDOW_SECS)), false)
                }
            }
            _ => (expires, false),
        };
        if association_expires <= wall {
            if let Some(original) = original_key {
                self.peering.enforcement.flows.remove(original);
            }
            return Err(Error::Rpc(denied));
        }
        if let Some(original) = original_key {
            if self
                .peering
                .enforcement
                .flows
                .renew(
                    original,
                    rule,
                    generation,
                    version,
                    expires,
                    association_expires,
                    closing_now,
                    wall,
                )
                .is_err()
            {
                self.peering.enforcement.flows.remove(original);
                return Err(Error::Rpc(denied));
            }
        } else {
            self.peering.enforcement.flows.authorize_new(
                key,
                rule,
                generation,
                version,
                expires,
                association_expires,
                closing_now,
                wall,
            )?;
        }
        Ok((Some(relation), is_new.then_some(key)))
    }

    pub(crate) fn peering_cancel_admission(&mut self, admission: (Option<PeeringRelationId>, Option<PeeringFlowKey>)) {
        if let (_, Some(key)) = admission {
            self.peering.enforcement.flows.remove(key);
        }
    }

    pub(crate) fn peering_forwarded(&mut self, relation: Option<PeeringRelationId>, bytes: usize) {
        if let Some(relation) = relation {
            let counters = self.peering.enforcement.forwarded.entry(relation).or_default();
            counters.0 = counters.0.saturating_add(1);
            counters.1 = counters.1.saturating_add(bytes as u64);
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_member_credential_permits_floors(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        credential: &PeeringMemberCredential,
    ) -> bool {
        self.peering_member_credential_permits_data(relation, network, credential)
            || self.peering_member_credential_permits_relay(relation, network, credential)
    }

    /// 数据用途检查：必须具备 data 权限，且 Access 与整关系水位均明确允许。
    pub(crate) fn peering_member_credential_permits_data(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        credential: &PeeringMemberCredential,
    ) -> bool {
        credential.data && self.member_proof_permits(relation, network, credential, RevocationPurpose::Access)
    }

    /// 中继用途检查：必须具备 relay 权限，且 Relay 与整关系水位均明确允许。
    pub(crate) fn peering_member_credential_permits_relay(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        credential: &PeeringMemberCredential,
    ) -> bool {
        credential.relay && self.member_proof_permits(relation, network, credential, RevocationPurpose::Relay)
    }

    fn member_proof_permits(
        &self,
        relation: PeeringRelationId,
        network: NetworkId,
        credential: &PeeringMemberCredential,
        purpose: RevocationPurpose,
    ) -> bool {
        credential.relation == relation
            && credential.issuing_network == network
            && self
                .management_state()
                .and_then(|state| state.peering_relation(&relation.bytes()))
                .is_some_and(|entry| entry.relation.generation == credential.generation)
            && self.peering.enforcement.floors.permits(
                relation,
                network,
                purpose,
                credential.generation,
                credential.policy_version,
            )
    }

    pub(crate) fn peering_member_credential_current(
        &self,
        relation: PeeringRelationId,
        credential: &PeeringMemberCredential,
        wall: u64,
    ) -> bool {
        credential.expires > wall.saturating_add(super::relation_wire::RELATION_RENEW_BEFORE_SECS)
            && self.peering_member_credential_permits_floors(relation, credential.issuing_network, credential)
    }

    fn peering_relation_matches(
        &self,
        relation: PeeringRelationId,
        remote_network: NetworkId,
        remote_root: [u8; 32],
        wall: u64,
    ) -> bool {
        let Some(state) = self.management_state() else {
            return false;
        };
        state.peering_relation(&relation.bytes()).is_some_and(|entry| {
            let value = &entry.relation;
            value.remote_network == remote_network
                && value.remote_root == remote_root
                && value.active_at(wall)
                && value.id(state.network(), state.root()).ok() == Some(relation)
        })
    }

    /// 绑定成员的统一 Peering 撤销水位持久文件；启动时读取，后续批准先落盘再发布。
    pub fn attach_peering_floor_file(&mut self, path: &Path) -> Result<()> {
        let floor = match PeeringAuthorizationFloor::load(path) {
            Ok(floor) => floor,
            Err(bee_core::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                PeeringAuthorizationFloor::new()
            }
            Err(error) => return Err(error),
        };
        self.peering.enforcement.floors = floor;
        self.peering.enforcement.floor_path = Some(path.to_path_buf());
        Ok(())
    }

    /// 安装经对端治理根验证的短期访问凭据。
    pub fn install_peering_access_credential(
        &mut self,
        bytes: &[u8],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        remote_root: [u8; 32],
        wall: u64,
    ) -> Result<()> {
        self.accept_access_credential(
            PeeringAccessCredential::decode(bytes)?,
            expected_network,
            expected_relation,
            remote_root,
            wall,
            CredentialSource::Administrator,
        )
    }

    pub(super) fn accept_access_credential(
        &mut self,
        credential: PeeringAccessCredential,
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        remote_root: [u8; 32],
        wall: u64,
        source: CredentialSource,
    ) -> Result<()> {
        if !self.peering_relation_matches(expected_relation, expected_network, remote_root, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let local_network = self
            .management_state()
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?
            .network();
        credential.verify_for_network_context(expected_network, expected_relation, remote_root, local_network, wall)?;
        if credential.delegation.as_ref().is_some_and(|d| d.scope.is_some()) {
            let remote = if credential.subject == self.id() {
                credential.target
            } else if credential.target == self.id() {
                credential.subject
            } else {
                return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
            };
            credential.check_member_signer(remote)?;
        }
        let active_generation = self
            .management_state()
            .and_then(|state| state.peering_relation(&expected_relation.bytes()))
            .map(|entry| entry.relation.generation)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        if credential.generation != active_generation {
            return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
        }
        let digest = credential.digest()?;
        let already_cached = self.peering.enforcement.credentials.contains_key(&digest);
        self.peering.enforcement.install_credential(credential.clone(), wall)?;
        if source == CredentialSource::Administrator
            && self.peering.enforcement.persistent_credentials.insert(digest)
            && let Err(error) = self.persist_peering_control()
        {
            self.peering.enforcement.persistent_credentials.remove(&digest);
            if !already_cached {
                self.peering.enforcement.remove_credential(&digest);
            }
            return Err(error);
        }
        let protected = self.peering_relation_protected_addresses();
        self.peering
            .enforcement
            .relation_wire
            .index_credential(&credential, self.id(), &protected);
        Ok(())
    }

    /// 验证并应用对端根签发的撤销水位。
    pub fn install_peering_revocation(
        &mut self,
        bytes: &[u8],
        root: [u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
    ) -> Result<bool> {
        let revocation = PeeringRevocation::decode(bytes)?;
        let changed =
            self.peering
                .enforcement
                .install_revocation(&revocation, root, expected_network, expected_relation)?;
        if changed {
            #[cfg(any(target_os = "linux", windows))]
            if matches!(
                revocation.purpose,
                RevocationPurpose::Access | RevocationPurpose::Relation
            ) {
                self.peering.forward.revoke_relation(expected_relation);
            }
            self.persist_peering_control()?;
        }
        Ok(changed)
    }

    /// 登记已验证的临时中继身份；调用方负责提供新鲜的一次性挑战。
    pub fn install_peering_relay_registration(
        &mut self,
        registration: &RelayRegistration,
        root: &[u8; 32],
        expected_network: NetworkId,
        expected_relation: PeeringRelationId,
        now: u64,
    ) -> Result<()> {
        if !self.peering_relation_matches(expected_relation, expected_network, *root, now) {
            return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
        }
        let credential = &registration.credential;
        if !self.peering.enforcement.floors.permits(
            expected_relation,
            expected_network,
            RevocationPurpose::Relay,
            credential.generation,
            credential.policy_version,
        ) {
            return Err(Error::Rpc(RpcFailure::PeeringRevoked));
        }
        let provider = self.id();
        let max_sessions;
        {
            use bee_core::management::RelayPolicyRole;
            use bee_core::peering::authorization::PeeringMemberInfo;
            let Some(governance) = self.management_state() else {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            };
            let provide = governance
                .peering_relay_policy(&expected_relation.bytes(), RelayPolicyRole::Provide)
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && (policy.valid_until == bee_core::management::PERMANENT || policy.valid_until > now)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let member = governance
                .member(&provider, now)
                .filter(|member| member.relay)
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            let provider_info = PeeringMemberInfo {
                node: provider,
                group: member.group.map(|group| group.get()),
                active: true,
            };
            if !provide.providers.matches(&provider_info) {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            let resources = governance
                .peering_resources(&expected_relation.bytes())
                .map(|entry| &entry.policy)
                .filter(|policy| {
                    policy.enabled
                        && policy.relay_forward
                        && (policy.valid_until == bee_core::management::PERMANENT || policy.valid_until > now)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringRelayDenied))?;
            if credential.max_circuits > provide.max_circuits.min(resources.max_circuits)
                || credential.max_pending > provide.max_pending.min(resources.max_pending)
                || credential.max_bytes_per_sec > provide.max_bytes_per_sec.min(resources.max_bytes_per_sec)
            {
                return Err(Error::Rpc(RpcFailure::PeeringRelayDenied));
            }
            max_sessions = usize::from(resources.max_sessions);
        }
        let state = &mut self.peering.enforcement;
        state.registrations.retain(|_, (_, expires)| *expires > now);
        let active_registrations = state
            .registrations
            .iter()
            .filter(|(_, (relation, _))| *relation == expected_relation)
            .count();
        if !state.registrations.contains_key(&credential.relay_id) && active_registrations >= max_sessions {
            return Err(Error::Rpc(RpcFailure::RateLimited));
        }
        state
            .registry
            .register(registration, *root, expected_network, expected_relation, provider, now)?;
        state.relay_credentials.retain(|_, credential| credential.expires > now);
        state
            .relay_credentials
            .insert(credential.relay_id, registration.credential.clone());
        state
            .registrations
            .insert(credential.relay_id, (expected_relation, credential.expires));
        Ok(())
    }
}
