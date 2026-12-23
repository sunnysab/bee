use crate::Node;
use bee_core::{
    Error, NetworkId, Result, RpcFailure,
    peering::{
        authorization::{
            PeeringAccessCredential, PeeringAuthorizationFloor, PeeringFlowKey, PeeringFlowTable,
            PeeringIssuerDelegation, PeeringRelationId, PeeringRevocation, RevocationPurpose,
        },
        discovery::{DirectoryCache, DirectoryRecord},
        privacy_relay::{RelayChannelTable, RelayCredential, RelayId, RelayRegistration, RelayRegistry},
        relation_link::PeeringMemberCredential,
    },
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

const ACCESS_CREDENTIAL_LIMIT: usize = 256;

/// 进程内临时状态；重启时不恢复中继注册或通道。
#[derive(Default)]
pub(crate) struct EnforcementState {
    pub(crate) credentials: BTreeMap<[u8; 32], PeeringAccessCredential>,
    pub(crate) floors: PeeringAuthorizationFloor,
    pub(super) floor_path: Option<PathBuf>,
    pub(crate) control_path: Option<PathBuf>,
    pub(crate) flows: PeeringFlowTable,
    pub(crate) registry: RelayRegistry,
    pub(crate) relay_credentials: BTreeMap<RelayId, RelayCredential>,
    pub(super) registrations: BTreeMap<bee_core::peering::privacy_relay::RelayId, (PeeringRelationId, u64)>,
    pub(crate) channels: RelayChannelTable,
    pub(crate) privacy: super::privacy_wire::PrivacyWireState,
    pub(crate) directory: DirectoryCache<DirectoryRecord>,
    pub(crate) directory_endpoints: BTreeMap<PeeringRelationId, (usize, SocketAddr)>,
    pub(crate) directory_requested: BTreeMap<PeeringRelationId, u64>,
    pub(crate) directory_refreshed: BTreeMap<PeeringRelationId, u64>,
    pub(crate) access_requested: BTreeMap<PeeringRelationId, u64>,
    pub(crate) issuer_delegations: BTreeMap<PeeringRelationId, PeeringIssuerDelegation>,
    pub(crate) relation_wire: super::relation_wire::RelationWireState,
    pub(crate) privacy_member: super::privacy_member::PrivacyMemberState,
    pub(crate) forwarded: BTreeMap<PeeringRelationId, (u64, u64)>,
}

impl EnforcementState {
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
        self.credentials.retain(|_, entry| entry.expires > now);
        let digest = credential.digest()?;
        if !self.credentials.contains_key(&digest) && self.credentials.len() >= ACCESS_CREDENTIAL_LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let advances = self.credentials.values().any(|old| {
            old.relation == credential.relation
                && old.issuing_network == credential.issuing_network
                && old.subject == credential.subject
                && old.target == credential.target
                && old.source == credential.source
                && old.destination == credential.destination
                && old.protocol == credential.protocol
                && old.source_ports == credential.source_ports
                && old.destination_ports == credential.destination_ports
                && (old.generation, old.policy_version) < (credential.generation, credential.policy_version)
        });
        if advances {
            self.flows.remove_relation(credential.relation);
        }
        self.credentials.insert(digest, credential);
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
            self.credentials.retain(|_, entry| {
                self.floors.permits(
                    entry.relation,
                    entry.issuing_network,
                    RevocationPurpose::Access,
                    entry.generation,
                    entry.policy_version,
                )
            });
            // 水位覆盖等版本，且流表不保存签发网络；不能保留关系内无法核验的旧流。
            self.flows.remove_relation(relation);
        }
        if matches!(
            revocation.purpose,
            RevocationPurpose::Relay | RevocationPurpose::Relation
        ) {
            self.registry.revoke_relation(relation);
            self.relay_credentials
                .retain(|_, credential| credential.relation != relation);
            self.registrations.retain(|_, (entry, _)| *entry != relation);
            self.channels.revoke_relation(relation);
            self.privacy.revoke_relation(relation);
            self.privacy_member.revoke_relation(relation);
        }
        if revocation.purpose == RevocationPurpose::Relation {
            self.directory.clear_relation(relation);
            self.directory_endpoints.remove(&relation);
            self.directory_requested.remove(&relation);
            self.directory_refreshed.remove(&relation);
            self.access_requested.remove(&relation);
            self.issuer_delegations.remove(&relation);
            self.relation_wire.revoke_relation(relation);
        }
        Ok(true)
    }

    pub(crate) fn clear_relation_runtime(&mut self, relation: PeeringRelationId) -> bool {
        let had_credentials = self.credentials.values().any(|entry| entry.relation == relation);
        self.credentials.retain(|_, entry| entry.relation != relation);
        self.flows.remove_relation(relation);
        self.registry.revoke_relation(relation);
        self.relay_credentials
            .retain(|_, credential| credential.relation != relation);
        self.registrations.retain(|_, (entry, _)| *entry != relation);
        self.channels.revoke_relation(relation);
        self.privacy.clear_relation_runtime(relation);
        self.privacy_member.revoke_relation(relation);
        self.directory.clear_relation(relation);
        self.directory_requested.remove(&relation);
        self.directory_refreshed.remove(&relation);
        self.access_requested.remove(&relation);
        self.relation_wire.revoke_relation(relation);
        had_credentials
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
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
    fn node_enforces_both_directions_and_invalidates_old_flows() {
        use bee_core::{
            management::{self as gov, Action, Effect, Op, OperationClaims, PERMANENT},
            peering::authorization::{
                AccessDirection, AccessRequest, PeeringAccessRule, PeeringMemberSelector, PortRange,
            },
        };
        let dir = crate::test_support::TempDir::new("bee-peering-access");
        let remote_root = Identity::generate().unwrap();
        let ([mut node, _], context, root, _) = super::super::tests::setup_with_roots(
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
        let wall = super::super::tests::WALL;
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        let static_session = super::super::ForwardingSession {
            identity: super::super::ForwardingIdentity::Static([1; 16]),
            generation: 1,
            data_epoch: [1; 16],
            authorized_until: wall + 100,
            expires_at_ms: 100_000,
            remote: remote_a,
        };
        assert_eq!(
            node.peering_authorize_packet(context, static_session, local, true, &[], wall)
                .unwrap(),
            (None, None)
        );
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
        assert!(matches!(
            node.peering_authorize_packet(context, static_session, local, true, &[], wall),
            Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied))
        ));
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
        let mut session = super::super::ForwardingSession {
            identity: super::super::ForwardingIdentity::Dynamic([1; 16]),
            generation: 1,
            data_epoch: [1; 16],
            authorized_until: wall + 100,
            expires_at_ms: 100_000,
            remote: remote_a,
        };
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
            .credentials
            .remove(&conflicting.digest().unwrap());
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
        assert!(
            node.peering_authorize_relation(relation, session, local, true, &packet(true, 0x10), wall)
                .is_err()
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
                .is_err()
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
        assert!(status[0].missing.contains(&"path_not_selected".to_owned()));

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
        let missing = missing_reasons(0, 1, true, true, false, false);
        assert!(missing.contains(&"member_session".to_owned()));
        assert!(missing.contains(&"peer_access_credential".to_owned()));
        assert!(missing.contains(&"privacy_relay_credential".to_owned()));
        assert!(missing.contains(&"relay_registration".to_owned()));
        assert!(!missing.contains(&"path_not_selected".to_owned()));
        let missing = missing_reasons(0, 0, false, false, false, false);
        assert!(missing.contains(&"path_not_selected".to_owned()));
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
}

#[cfg(target_os = "linux")]
impl Node {
    /// 返回已认证链路所属的统一关系；静态网关没有最终成员证据。
    fn peering_context_relation(
        &self,
        context: bee_core::PeerContextId,
        session: super::ForwardingSession,
        denied: RpcFailure,
    ) -> Result<Option<PeeringRelationId>> {
        use super::ForwardingIdentity;
        let Some(state) = self.management_state() else {
            return Ok(None);
        };
        match session.identity {
            ForwardingIdentity::Static(_) => {
                let Some(peer) = self.peering.peers.get(&context.bytes()) else {
                    return Err(Error::Rpc(denied));
                };
                let network = peer.config.trust.remote().0;
                if state
                    .peering_relations()
                    .any(|entry| entry.relation.remote_network == network)
                {
                    return Err(Error::Rpc(denied));
                }
                Ok(None)
            }
            ForwardingIdentity::Dynamic(_) => {
                let link = self
                    .peering
                    .dynamic_links
                    .get(&context.bytes())
                    .ok_or(Error::Rpc(denied))?;
                let declaration = &link.trust.declaration;
                let (network, root) =
                    if declaration.publisher == state.network() && declaration.publisher_root == state.root() {
                        (declaration.recipient, declaration.recipient_root)
                    } else if declaration.recipient == state.network() && declaration.recipient_root == state.root() {
                        (declaration.publisher, declaration.publisher_root)
                    } else {
                        return Err(Error::Rpc(denied));
                    };
                let relation = PeeringRelationId::derive(state.network(), &state.root(), network, &root)?;
                if state.peering_relation(&relation.bytes()).is_some() {
                    Ok(Some(relation))
                } else if state
                    .peering_relations()
                    .any(|entry| entry.relation.remote_network == network)
                {
                    Err(Error::Rpc(denied))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub(crate) fn peering_authorize_packet(
        &mut self,
        context: bee_core::PeerContextId,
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
        let Some(relation) = self.peering_context_relation(context, session, denied)? else {
            return Ok((None, None));
        };
        self.peering_authorize_relation(relation, session, local, outbound, packet, wall)
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_authorize_relation(
        &mut self,
        relation: PeeringRelationId,
        session: super::ForwardingSession,
        local: bee_core::NodeId,
        outbound: bool,
        packet: &[u8],
        wall: u64,
    ) -> Result<(Option<PeeringRelationId>, Option<PeeringFlowKey>)> {
        use bee_core::{
            packet::PacketView,
            peering::authorization::{
                AccessDecision, AccessDirection, AccessRequest, PROTOCOL_TCP, PROTOCOL_UDP, PeeringFlowKey,
                PeeringMemberInfo, evaluate_access,
            },
        };
        let denied = if outbound {
            RpcFailure::PeeringMemberEgressDenied
        } else {
            RpcFailure::PeeringMemberIngressDenied
        };
        let ip = PacketView::parse(packet).map_err(|_| Error::Rpc(denied))?;
        let transport = ip.firewall_transport().ok_or(Error::Rpc(denied))?;
        let protocol = transport.protocol();
        let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
        let initiation = if protocol == PROTOCOL_TCP {
            let flags = transport.tcp().ok_or(Error::Rpc(denied))?.flags;
            flags & 0x02 != 0 && flags & 0x10 == 0
        } else if protocol == PROTOCOL_UDP {
            false
        } else {
            transport.echo().ok_or(Error::Rpc(denied))?.request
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
        let key = PeeringFlowKey::from_request(&request);
        let directory_group = self.peering_directory_member_group(relation, session.remote, wall);
        let existing = self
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
            })
            .or_else(|| {
                self.peering
                    .enforcement
                    .flows
                    .known_flow(key)
                    .map(|entry| (key, entry, false))
            })
            .or_else(|| {
                self.peering
                    .enforcement
                    .flows
                    .known_flow(key.reverse())
                    .map(|entry| (key.reverse(), entry, true))
            });
        let state = self.management_state().ok_or(Error::Rpc(denied))?;
        let Some(relation_entry) = state.peering_relation(&relation.bytes()).map(|entry| &entry.relation) else {
            self.peering.enforcement.flows.remove_relation(relation);
            return Err(Error::Rpc(denied));
        };
        if !relation_entry.active_at(wall) || state.member(&local, wall).is_none_or(|member| !member.data) {
            self.peering.enforcement.flows.remove_relation(relation);
            return Err(Error::Rpc(denied));
        }
        if let Some(resources) = state.peering_resources(&relation.bytes()) {
            let policy = &resources.policy;
            if !policy.enabled || (policy.valid_until != u64::MAX && policy.valid_until <= wall) {
                self.peering.enforcement.flows.remove_relation(relation);
                return Err(Error::Rpc(denied));
            }
        }
        let generation = relation_entry.generation;
        let local_network = state.network();
        let remote_network = relation_entry.remote_network;
        let local_member = state
            .member(&local, wall)
            .filter(|member| member.data)
            .ok_or(Error::Rpc(denied))?;
        let mut canonical = request;
        let (original_key, local_is_initiator, active_rule_group) = if let Some((original, active, reverse)) = existing
        {
            if reverse && initiation {
                return Err(Error::Rpc(denied));
            }
            let Some(rule_entry) = state.peering_access_rule(&active.rule).filter(|entry| {
                entry.rule.relation == relation
                    && entry.rule.version == active.policy_version
                    && entry.rule.valid_until > wall
                    && active.generation == generation
            }) else {
                self.peering.enforcement.flows.remove(original);
                return Err(Error::Rpc(denied));
            };
            canonical.initiator = original.initiator;
            canonical.target = original.target;
            canonical.initiator_address = original.source;
            canonical.target_address = original.destination;
            canonical.source_port = original.source_port;
            canonical.destination_port = original.destination_port;
            let rule_group = match &rule_entry.rule.target {
                bee_core::management::PeeringMemberSelector::Dynamic { group: Some(group), .. } => Some(*group),
                _ => None,
            };
            (
                Some(original),
                rule_entry.rule.direction == AccessDirection::LocalToRemote,
                rule_group,
            )
        } else {
            if protocol == PROTOCOL_TCP && !initiation
                || protocol != PROTOCOL_TCP && protocol != PROTOCOL_UDP && !initiation
            {
                return Err(Error::Rpc(denied));
            }
            (None, outbound, None)
        };
        canonical.direction = AccessDirection::LocalToRemote;
        let matches = |credential: &&PeeringAccessCredential| {
            credential.issuing_network == remote_network
                && credential.matches_request(&canonical, wall)
                && self.peering.enforcement.floors.permits(
                    relation,
                    remote_network,
                    RevocationPurpose::Access,
                    credential.generation,
                    credential.policy_version,
                )
        };
        let credential = self
            .peering
            .enforcement
            .credentials
            .values()
            .filter(matches)
            .max_by_key(|credential| (credential.generation, credential.policy_version, credential.expires))
            .ok_or(Error::Rpc(denied))?;
        let remote_group = if local_is_initiator {
            directory_group.or(active_rule_group)
        } else {
            credential.subject_group
        };
        if !local_is_initiator
            && self
                .peering
                .enforcement
                .credentials
                .values()
                .filter(matches)
                .any(|other| {
                    (other.generation, other.policy_version) == (credential.generation, credential.policy_version)
                        && other.subject_group != credential.subject_group
                })
        {
            if let Some(original) = original_key {
                self.peering.enforcement.flows.remove(original);
            }
            return Err(Error::Rpc(denied));
        }
        let credential_expires = credential.expires;
        let local_info = PeeringMemberInfo {
            node: local,
            group: local_member.group.map(|group| group.get()),
            active: true,
        };
        let remote_info = PeeringMemberInfo {
            node: session.remote,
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
        let AccessDecision::Allowed { rule, version, expires } = evaluate_access(
            state.peering_access_rules(&relation.bytes()).map(|entry| &entry.rule),
            &policy_request,
            initiator,
            target,
            wall,
        ) else {
            if let Some(original) = original_key {
                self.peering.enforcement.flows.remove(original);
            }
            return Err(Error::Rpc(denied));
        };
        let expires = expires.min(credential_expires).min(relation_entry.expires);
        canonical.direction = AccessDirection::LocalToRemote;
        if !self.peering.enforcement.floors.permits(
            relation,
            local_network,
            RevocationPurpose::Access,
            generation,
            version,
        ) {
            self.peering.enforcement.flows.remove_relation(relation);
            return Err(Error::Rpc(denied));
        }
        if !self.peering.enforcement.credentials.values().any(|credential| {
            credential.issuing_network == remote_network
                && credential.generation == generation
                && credential.matches_request(&canonical, wall)
                && self.peering.enforcement.floors.permits(
                    relation,
                    remote_network,
                    RevocationPurpose::Access,
                    credential.generation,
                    credential.policy_version,
                )
        }) {
            if let Some((original, _, _)) = existing {
                self.peering.enforcement.flows.remove(original);
            }
            return Err(Error::Rpc(denied));
        }
        if let Some(original) = original_key {
            if self
                .peering
                .enforcement
                .flows
                .renew(original, rule, generation, version, expires, wall)
                .is_err()
            {
                self.peering.enforcement.flows.remove(original);
                return Err(Error::Rpc(denied));
            }
        } else {
            self.peering
                .enforcement
                .flows
                .authorize_new(key, rule, generation, version, expires, wall)?;
        }
        Ok((Some(relation), existing.is_none().then_some(key)))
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
fn purpose_status(
    relation: &bee_core::management::PeeringRelation,
    policy: Option<(bool, u64, u64, u64)>,
    wall: u64,
) -> crate::status::PeeringPurposeStatus {
    let (enabled, version, expires, rules) = policy.unwrap_or((false, 0, 0, 0));
    let state = if !relation.enabled {
        "relation_revoked"
    } else if wall >= relation.expires {
        "relation_expired"
    } else if wall < relation.not_before {
        "relation_not_yet_active"
    } else if policy.is_none() {
        "policy_missing"
    } else if !enabled {
        "policy_disabled"
    } else if wall >= expires {
        "policy_expired"
    } else {
        "approved"
    };
    crate::status::PeeringPurposeStatus {
        approved: state == "approved",
        state: state.to_owned(),
        reason: (state != "approved").then(|| state.to_owned()),
        version,
        expires,
        rules,
    }
}

#[cfg(any(target_os = "linux", windows))]
fn missing_reasons(
    member_sessions: u64,
    gateway_sessions: u64,
    selected_path: bool,
    relay_approved: bool,
    has_credential: bool,
    has_registration: bool,
) -> Vec<String> {
    let mut missing = Vec::new();
    if member_sessions == 0 {
        missing.push("member_session".to_owned());
    }
    if !selected_path {
        missing.push("path_not_selected".to_owned());
    }
    if !has_credential {
        missing.push("peer_access_credential".to_owned());
    }
    if relay_approved && gateway_sessions > 0 && member_sessions == 0 && !has_registration {
        missing.push("privacy_relay_credential".to_owned());
        missing.push("relay_registration".to_owned());
    }
    missing
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    pub(crate) fn peering_relation_status(&self, wall: u64, now: u64) -> Vec<crate::status::PeeringRelationStatus> {
        use bee_core::management::RelayPolicyRole;
        let Some(state) = self.management_state() else {
            return Vec::new();
        };
        state
            .peering_relations()
            .filter_map(|entry| {
                let relation = &entry.relation;
                let id = relation.id(state.network(), state.root()).ok()?;
                let key = id.bytes();
                let discovery = purpose_status(
                    relation,
                    state.peering_discovery(&key).map(|entry| {
                        let p = &entry.policy;
                        (p.enabled, p.version, p.valid_until, 0)
                    }),
                    wall,
                );
                let rules: Vec<_> = state.peering_access_rules(&key).collect();
                let active_rules = rules.iter().filter(|entry| entry.rule.valid_until > wall).count() as u64;
                let access_policy = (!rules.is_empty()).then(|| {
                    (
                        true,
                        rules.iter().map(|entry| entry.rule.version).max().unwrap_or(0),
                        rules.iter().map(|entry| entry.rule.valid_until).max().unwrap_or(0),
                        active_rules,
                    )
                });
                let access = purpose_status(relation, access_policy, wall);
                let relay_policy = [RelayPolicyRole::Borrow, RelayPolicyRole::Provide]
                    .into_iter()
                    .filter_map(|role| state.peering_relay_policy(&key, role))
                    .map(|entry| &entry.policy)
                    .max_by_key(|policy| {
                        (
                            policy.enabled && policy.valid_until > wall,
                            policy.enabled,
                            policy.version,
                        )
                    })
                    .map(|p| (p.enabled, p.version, p.valid_until, 0));
                let relay = purpose_status(relation, relay_policy, wall);
                let resources = purpose_status(
                    relation,
                    state.peering_resources(&key).map(|entry| {
                        let p = &entry.policy;
                        (p.enabled, p.version, p.valid_until, 0)
                    }),
                    wall,
                );
                let mut member_sessions = 0u64;
                let mut gateway_sessions = 0u64;
                let mut selected_path = false;
                let privacy_member_sessions = self.peering.enforcement.privacy_member.active_sessions(id, wall);
                member_sessions += privacy_member_sessions;
                selected_path |= privacy_member_sessions > 0;
                #[cfg(target_os = "linux")]
                {
                    for link in self.peering.dynamic_links.values() {
                        let declaration = &link.trust.declaration;
                        let remote_matches = (declaration.publisher == relation.remote_network
                            && declaration.publisher_root == relation.remote_root)
                            || (declaration.recipient == relation.remote_network
                                && declaration.recipient_root == relation.remote_root);
                        if !remote_matches {
                            continue;
                        }
                        let status = link.status(self, wall, now);
                        if status.handshake != crate::status::PeeringHandshakeState::Established {
                            continue;
                        }
                        match status.role {
                            crate::status::PeeringRole::Member => member_sessions += 1,
                            crate::status::PeeringRole::Gateway => gateway_sessions += 1,
                        }
                        selected_path |= link
                            .route
                            .as_ref()
                            .is_some_and(|route| self.peering_forwarding_session(route.context, wall, now).is_ok());
                    }
                    for peer in self.peering.peers.values() {
                        if peer.config.trust.remote().0 == relation.remote_network
                            && self
                                .peering_link_status(peer.config.trust.context(), wall, now)
                                .handshake
                                == crate::status::PeeringHandshakeState::Established
                        {
                            gateway_sessions += 1;
                            selected_path |= self
                                .peering_mappings()
                                .any(|(route, installed)| installed && route.context == peer.config.trust.context());
                        }
                    }
                }
                #[cfg(windows)]
                {
                    for link in self.peering.dynamic_links.values() {
                        let declaration = &link.trust.declaration;
                        let remote_matches = (declaration.publisher == relation.remote_network
                            && declaration.publisher_root == relation.remote_root)
                            || (declaration.recipient == relation.remote_network
                                && declaration.recipient_root == relation.remote_root);
                        if !remote_matches
                            || !link
                                .active
                                .as_ref()
                                .is_some_and(|entry| self.live_dynamic_forwarding(entry, wall, now))
                        {
                            continue;
                        }
                        match link.id.local_role {
                            bee_core::peering::Role::Member => member_sessions += 1,
                            bee_core::peering::Role::Gateway => gateway_sessions += 1,
                        }
                        selected_path |= link.route.is_some();
                    }
                    if let Ok((ticket, _)) = self.live_local_peering(wall, now) {
                        for peer in self.peering.peers.values() {
                            if peer.config.trust.remote().0 == relation.remote_network
                                && peer.active.as_ref().is_some_and(|channel| {
                                    channel.live(&peer.config.trust, ticket.claims.revision, wall, now)
                                })
                            {
                                gateway_sessions += 1;
                                selected_path |= self
                                    .peering
                                    .routes
                                    .iter()
                                    .any(|route| route.context == peer.config.trust.context());
                            }
                        }
                    }
                }
                let has_credential = self.peering.enforcement.credentials.values().any(|credential| {
                    credential.relation == id
                        && credential.expires > wall
                        && self.peering.enforcement.floors.permits(
                            id,
                            credential.issuing_network,
                            RevocationPurpose::Access,
                            credential.generation,
                            credential.policy_version,
                        )
                });
                let has_registration = self
                    .peering
                    .enforcement
                    .registrations
                    .values()
                    .any(|(relation, expires)| *relation == id && *expires > wall)
                    || self.peering.enforcement.privacy.has_active_holder(id, wall);
                let missing = missing_reasons(
                    member_sessions,
                    gateway_sessions,
                    selected_path,
                    relay.approved,
                    has_credential,
                    has_registration,
                );
                let (forwarded_frames, forwarded_bytes) =
                    self.peering.enforcement.forwarded.get(&id).copied().unwrap_or_default();
                Some(crate::status::PeeringRelationStatus {
                    relation: crate::management_rpc::hex(&key),
                    remote_network: crate::management_rpc::hex(&relation.remote_network),
                    remote_root: crate::management_rpc::hex(&relation.remote_root),
                    generation: relation.generation,
                    active: relation.active_at(wall),
                    expires: relation.expires,
                    discovery,
                    access,
                    relay,
                    resources,
                    member_sessions,
                    gateway_sessions,
                    selected_path,
                    forwarded_frames,
                    forwarded_bytes,
                    missing,
                })
            })
            .collect()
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
        let permits = |purpose| {
            self.peering.enforcement.floors.permits(
                relation,
                network,
                purpose,
                credential.generation,
                credential.policy_version,
            )
        };
        (!credential.data || permits(RevocationPurpose::Access))
            && (!credential.relay || permits(RevocationPurpose::Relay))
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
        if !self.peering_relation_matches(expected_relation, expected_network, remote_root, wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        let credential = PeeringAccessCredential::decode(bytes)?;
        credential.verify_for_network(expected_network, expected_relation, remote_root, wall)?;
        let active_generation = self
            .management_state()
            .and_then(|state| state.peering_relation(&expected_relation.bytes()))
            .map(|entry| entry.relation.generation)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        if credential.generation != active_generation {
            return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
        }
        self.peering
            .enforcement
            .relation_wire
            .index_credential(&credential, self.id());
        self.peering.enforcement.install_credential(credential, wall)?;
        self.persist_peering_control()?;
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
