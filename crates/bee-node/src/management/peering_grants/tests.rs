use super::*;
use crate::{autonomy::tests::Lab, management::sync::Packet};
use bee_core::RpcFailure;
use bee_core::{
    management::{Action, PeeringApproval, ReleaseAddress},
    peering::AddressScope,
    routing::CidrPrefix,
};

const WALL: u64 = 1000;
const LOCAL: NetworkId = [7; 6];
const REMOTE: NetworkId = [8; 6];
const PURPOSE: GrantPurpose = GrantPurpose::RecipientToPublisher;

/// `local_root` 和 `remote_root` 是两侧治理根；两份声明必须派生出同一个配对身份。
/// `local` 为真表示本网是发布方，声明由本网根签发；否则由对端根签发。
fn declaration(
    local_root: &Identity,
    remote_root: &Identity,
    issuer: &Identity,
    local: bool,
) -> ExportDeclaration {
    let (signer, publisher_root, recipient_root) = if local {
        (local_root, local_root.public(), remote_root.public())
    } else {
        (remote_root, remote_root.public(), local_root.public())
    };
    let prefix = CidrPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap();
    ExportDeclaration {
        publisher: if local { LOCAL } else { REMOTE },
        publisher_root,
        recipient: if local { REMOTE } else { LOCAL },
        recipient_root,
        direction: if local {
            PURPOSE
        } else {
            GrantPurpose::PublisherToRecipient
        },
        version: 1,
        generation: 1,
        issuer: signer.public(),
        not_before: WALL,
        expires: WALL + 1800,
        gateways: vec![],
        scope: AddressScope {
            sources: vec![prefix],
            destinations: vec![prefix],
        },
        credential_issuers: vec![issuer.public()],
        signature: [0; 64],
    }
    .sign(signer)
    .unwrap()
}

fn delegation(declaration: ExportDeclaration, dir: &Path) -> LocalGrantDelegation {
    LocalGrantDelegation {
        declaration,
        observations_file: dir.join("observations"),
        audience: [3; 32],
    }
}

fn fixture(local: bool) -> (Lab, MemberGrant) {
    let signer = Identity::generate().unwrap();
    let remote = Identity::generate().unwrap();
    let mut lab =
        Lab::with_prepared_management(2, true, crate::Limits::default(), |root, ids, dir| {
            let declarations = [
                declaration(root, &remote, &signer, true),
                declaration(root, &remote, &remote, false),
            ];
            let actions = declarations.iter().map(|d| {
                let digest = peering_content_digest(&d.encode().unwrap());
                Action::PeeringApproval(PeeringApproval {
                    import_key: delegation(d.clone(), dir).key().digest().unwrap(),
                    generation: 1,
                    version: 1,
                    digest,
                    limits: digest,
                    expected_op: bee_core::management::OpId::NONE,
                    enabled: true,
                })
            });
            let state = Lab::management_state(root, ids, true, actions);
            let mut observations = PeeringObservationStore::new();
            for d in declarations {
                let digest = peering_content_digest(&d.encode().unwrap());
                observations
                    .observe(
                        delegation(d, dir).key(),
                        PeeringVersion {
                            generation: 1,
                            version: 1,
                        },
                        digest,
                        &state,
                    )
                    .unwrap();
            }
            observations.save(&dir.join("observations")).unwrap();
            Lab::management_configs(root, ids, dir, &state)
        });
    let remote_d = declaration(&lab.root, &remote, &remote, false);
    let d = declaration(&lab.root, &remote, &signer, true);
    let index = usize::from(!local);
    let authority = lab.nodes[0].id();
    let initial = MemberGrant {
        publisher: LOCAL,
        recipient: REMOTE,
        audience: [3; 32],
        declaration: peering_content_digest(&d.encode().unwrap()),
        subject: lab.nodes[index].identity.public(),
        issuer: signer.public(),
        generation: 1,
        version: 1,
        ticket_revision: 1,
        sequence: 1,
        not_before: WALL,
        expires: WALL + 20,
        purpose: PURPOSE,
        addresses: vec![GrantAddress {
            address: format!("10.0.0.{}", index + 1).parse().unwrap(),
            generation: 1,
            expires: u64::MAX,
        }],
        signature: [0; 64],
    }
    .sign(&signer)
    .unwrap();
    let root = std::mem::replace(&mut lab.root, Identity::generate().unwrap());
    lab.nodes[0].attach_management_signer(root).unwrap();
    let service = &mut lab.nodes[0];
    assert!(matches!(
        service.enable_peering_grants(
            Identity::generate().unwrap(),
            vec![delegation(d.clone(), &lab.dir)],
            true,
            WALL
        ),
        Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))
    ));
    service
        .enable_peering_grants(signer, vec![delegation(d.clone(), &lab.dir)], true, WALL)
        .unwrap();
    let node = &mut lab.nodes[index];
    let expectation = GrantExpectation {
        publisher: REMOTE,
        recipient: LOCAL,
        audience: [3; 32],
        declaration: peering_content_digest(&remote_d.encode().unwrap()),
        subject: remote.public(),
        issuer: remote.public(),
        generation: 1,
        version: 1,
        purpose: GrantPurpose::PublisherToRecipient,
    };
    let observations = PeeringObservationStore::load(&lab.dir.join("observations")).unwrap();
    let trust = node
        .authorize_dynamic_peering(expectation, remote.public(), remote_d, &observations, WALL)
        .unwrap();
    node.configure_dynamic_peering_receiver(
        initial.clone(),
        trust,
        vec![CidrPrefix::new(initial.addresses[0].address, 32).unwrap()],
        vec![CidrPrefix::new([10, 1, 0, 1].into(), 32).unwrap()],
    )
    .unwrap();
    node.enable_peering_grant_renewal(authority, delegation(d, &lab.dir), WALL)
        .unwrap();
    (lab, initial)
}

#[test]
fn direct_member_renews_over_authenticated_udp_and_replays_are_idempotent() {
    let (mut lab, old) = fixture(false);
    lab.pump(0, 10_000);
    let authority = lab.nodes[0].id();
    let node = &mut lab.nodes[1];
    let (context, grant) = node.local_peering_grant(PURPOSE).unwrap();
    let grant = grant.clone();
    assert!(grant.sequence > old.sequence);
    assert_eq!(grant.expires, grant.not_before + 300);
    assert_eq!(grant.addresses, old.addresses);
    let renewal = node.peering.dynamic_links[&context.bytes()]
        .governance
        .renewal
        .as_ref()
        .unwrap();
    let expected = node
        .local_expectation(&renewal.delegation, old.issuer)
        .unwrap();
    verify_for_network(&grant, &expected, WALL + 10).unwrap();
    let request_id = renewal.request_id.unwrap();
    let bytes = grant.encode().unwrap();
    node.receive_grant(authority, request_id, &bytes, WALL + 10, 10_000)
        .unwrap();
    assert!(
        node.receive_grant([9; 32], request_id, &bytes, WALL + 10, 10_000)
            .is_err()
    );
    assert!(
        node.receive_grant(authority, [0; 16], &bytes, WALL + 10, 10_000)
            .is_err()
    );
    assert!(matches!(
        node.install_local_grant(context, old, WALL + 10, 10_000),
        Err(Error::Rpc(RpcFailure::PeeringStaleGrant))
    ));
    let other = PeerContextId::derive((LOCAL, node.id()), ([9; 6], authority)).unwrap();
    assert!(
        node.install_local_grant(other, grant.clone(), WALL + 10, 10_000)
            .is_err()
    );
    assert_eq!(node.local_peering_grant(PURPOSE).unwrap().1, &grant);
    lab.pump(240_000, 255_000);
    let next = lab.nodes[1].local_peering_grant(PURPOSE).unwrap().1;
    assert!(next.sequence > grant.sequence);
    verify_for_network(next, &expected, grant.expires + 1).unwrap();
}

#[test]
fn renewing_a_grant_preserves_the_management_version() {
    use std::sync::atomic::Ordering;
    let (mut lab, _) = fixture(true);
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    let previous = node.local_peering_grant(PURPOSE).unwrap().1.sequence;
    // 单独运行续签，排除 management_tick 同时发布地址和治理变更的影响。
    let mut plane = node.management_plane.take().unwrap();
    let version = plane.version.load(Ordering::Acquire);
    node.renew_peering_grant(&mut plane, WALL + 245, 245_000)
        .unwrap();
    assert!(node.local_peering_grant(PURPOSE).unwrap().1.sequence > previous);
    assert_eq!(plane.version.load(Ordering::Acquire), version);
    node.management_plane = Some(plane);
}

#[test]
fn self_issuance_protects_the_reservation_and_respects_live_denial() {
    let (mut lab, old) = fixture(true);
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    let (context, issued) = node.local_peering_grant(PURPOSE).unwrap();
    let issued = issued.clone();
    assert!(issued.sequence > old.sequence);
    assert!(
        node.peering.dynamic_links[&context.bytes()]
            .governance
            .renewal
            .as_ref()
            .unwrap()
            .request_id
            .is_none()
    );
    let plane = node.management_plane.as_ref().unwrap();
    let claim = plane
        .state
        .claims()
        .into_iter()
        .find(|item| item.address == issued.addresses[0].address)
        .unwrap();
    let release = super::super::tests::op(
        plane.signer.as_ref().unwrap(),
        plane.state.next_root_sequence().unwrap(),
        Action::ReleaseAddress(ReleaseAddress { claim: claim.claim }),
        vec![],
    );
    assert!(matches!(
        node.submit_config(release, WALL + 5, 5000),
        Err(Error::Ipam(bee_core::IpamError::ClaimConflict))
    ));
    let renewal = node.peering.dynamic_links[&context.bytes()]
        .governance
        .renewal
        .as_ref()
        .unwrap();
    let file = &renewal.delegation.observations_file;
    let mut observations = PeeringObservationStore::load(file).unwrap();
    observations
        .deny(renewal.delegation.key(), node.authorized_config().unwrap())
        .unwrap();
    observations.save(file).unwrap();
    assert!(matches!(
        node.install_local_grant(context, issued, WALL + 5, 5000),
        Err(Error::Rpc(RpcFailure::PeeringApprovalRequired))
    ));
}

#[test]
fn grant_packets_are_direct_and_cannot_select_a_different_member_or_network() {
    let (mut lab, old) = fixture(false);
    lab.pump(0, 10_000);
    let peer = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    let mut request = PeeringGrantRequest {
        request_id: [2; 16],
        recipient: REMOTE,
        audience: old.audience,
        declaration: old.declaration,
        purpose: PURPOSE,
        gateway: peer,
    };
    let packet = |request: &PeeringGrantRequest| {
        Packet {
            network: LOCAL,
            epoch: 1,
            round: 1,
            message: Message::PeeringGrantRequest(request.clone()),
        }
        .encode()
        .unwrap()
    };
    let bytes = packet(&request);
    assert_eq!(bytes[0], 12);
    assert!(Packet::decode(&bytes[..bytes.len() - 1]).is_err());
    let plane = node.management_plane.as_mut().unwrap();
    assert!(
        plane
            .sync
            .receive(peer, &bytes, &plane.state, WALL + 10, 10_000, true)
            .is_err()
    );
    plane.outgoing.clear();
    node.receive_management(peer, &bytes, WALL + 10, 10_000)
        .unwrap();
    let plane = node.management_plane.as_ref().unwrap();
    assert_eq!(plane.outgoing.len(), 1);
    let (target, response) = plane.outgoing.front().unwrap();
    assert_eq!(*target, peer);
    assert_eq!(response[0], 13);
    let Message::PeeringGrantResponse { request_id, grant } =
        Packet::decode(response).unwrap().message
    else {
        panic!()
    };
    assert_eq!(request_id, request.request_id);
    assert_eq!(MemberGrant::decode(&grant).unwrap().subject, old.subject);
    request.gateway = node.id();
    assert!(
        node.receive_management(peer, &packet(&request), WALL + 10, 10_000)
            .is_err()
    );
    request.gateway = peer;
    request.recipient = [9; 6];
    assert!(
        node.receive_management(peer, &packet(&request), WALL + 10, 10_000)
            .is_err()
    );
}

#[test]
fn rotation_switches_issuer_and_immediately_renews_without_waiting_for_expiry() {
    let (mut lab, _) = fixture(true);
    lab.pump(0, 5000);
    let node = &mut lab.nodes[0];
    let (context, grant) = node.local_peering_grant(PURPOSE).unwrap();
    let old = grant.clone();
    let renewal = node.peering.dynamic_links[&context.bytes()]
        .governance
        .renewal
        .as_ref()
        .unwrap();
    let key = renewal.delegation.key();
    let path = renewal.delegation.observations_file.clone();
    let mut observations = PeeringObservationStore::load(&path).unwrap();
    let plane = node.management_plane.as_ref().unwrap();
    let root = plane.signer.as_ref().unwrap();
    let next = ExportDeclaration {
        version: 2,
        expires: WALL + 3600,
        ..renewal.delegation.declaration.clone()
    }
    .sign(root)
    .unwrap();
    let file = lab.dir.join("next");
    let bytes = next.encode().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&file, &bytes).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let digest = peering_content_digest(&bytes);
    let import_key = key.digest().unwrap();
    let state = &plane.state;
    observations
        .observe(
            key,
            PeeringVersion {
                generation: 1,
                version: 2,
            },
            digest,
            state,
        )
        .unwrap();
    let op = super::super::tests::op(
        root,
        state.next_root_sequence().unwrap(),
        Action::PeeringApproval(PeeringApproval {
            import_key,
            generation: 1,
            version: 2,
            digest,
            limits: digest,
            expected_op: state.peering_approval(&import_key).unwrap().op,
            enabled: true,
        }),
        vec![],
    );
    node.submit_config(op, WALL + 5, 5000).unwrap();
    lab.pump(5000, 8000);
    let node = &mut lab.nodes[0];
    assert!(node.refresh_renewal(context, &file, WALL + 8).is_err());
    observations
        .clear_denial(key, node.authorized_config().unwrap())
        .unwrap();
    observations.save(&path).unwrap();
    node.refresh_issuer(std::slice::from_ref(&file), WALL + 8)
        .unwrap();
    node.refresh_renewal(context, &file, WALL + 8).unwrap();
    lab.pump(8000, 9000);
    let grant = lab.nodes[0].local_peering_grant(PURPOSE).unwrap().1;
    assert_eq!((grant.version, grant.declaration), (2, digest));
    assert!(grant.sequence > old.sequence && grant.not_before < old.expires - 60);
    grant.verify_signature_at(WALL + 9).unwrap();
}

#[test]
fn rotation_without_a_new_approval_keeps_the_current_grant_and_schedule() {
    let (mut lab, _) = fixture(true);
    lab.pump(0, 5_000);
    let node = &mut lab.nodes[0];
    let (context, issued) = node.local_peering_grant(PURPOSE).unwrap();
    let issued = issued.clone();
    let missing = lab.dir.join("no-successor");
    node.refresh_import(context, WALL + 5).unwrap();
    node.refresh_issuer(std::slice::from_ref(&missing), WALL + 5)
        .unwrap();
    node.refresh_renewal(context, &missing, WALL + 5).unwrap();
    lab.pump(5_000, 10_000);
    let node = &lab.nodes[0];
    assert_eq!(node.local_peering_grant(PURPOSE).unwrap().1, &issued);
    let link = &node.peering.dynamic_links[&context.bytes()];
    assert_eq!(link.rotation_status(WALL + 10, 10_000).phase, "active");
}

#[test]
fn transit_requires_separate_approval_and_honors_revocation() {
    use bee_core::peering::transit::{TransitExpectation, TransitScope};

    let (mut lab, member_grant) = fixture(false);
    lab.pump(0, 5_000);
    let holder = lab.nodes[1].id();
    let node = &mut lab.nodes[0];
    let plane = node.management_plane.as_ref().unwrap();
    let (_, delegations) = plane.grants.as_ref().unwrap().signing.as_ref().unwrap();
    let d = &delegations[0];
    let source = CidrPrefix::new([10, 1, 0, 1].into(), 32).unwrap();
    let destination = CidrPrefix::new([10, 0, 0, 1].into(), 32).unwrap();
    let scope =
        TransitScope::for_declaration(&d.declaration, d.audience, source, destination).unwrap();
    assert!(matches!(
        node.issue_transit_grant(holder, scope, WALL + 5, 5000),
        Err(Error::Rpc(RpcFailure::TransitApprovalDenied))
    ));
    let approval = scope
        .approval(1, bee_core::management::OpId::NONE, true)
        .unwrap();
    let key = approval.import_key;
    let op = super::super::tests::op(
        plane.signer.as_ref().unwrap(),
        plane.state.next_root_sequence().unwrap(),
        Action::PeeringApproval(approval),
        vec![],
    );
    node.submit_config(op, WALL + 5, 5000).unwrap();
    lab.pump(5000, 8000);
    let node = &mut lab.nodes[0];
    let grant = node
        .issue_transit_grant(holder, scope, WALL + 8, 8000)
        .unwrap();
    assert_eq!(grant.subject, member_grant.subject);
    assert_ne!(grant.issuer, member_grant.issuer);
    let state = node.authorized_config().unwrap();
    let mut expected = TransitExpectation {
        scope,
        issuer: state.root(),
        ticket_revision: member_grant.ticket_revision,
        revision: scope.approved_revision(state).ok(),
    };
    let query = |expected: &TransitExpectation| {
        grant.authorize(
            expected,
            holder,
            scope.peering(),
            source.addr(),
            destination.addr(),
            WALL + 10,
        )
    };
    query(&expected).unwrap();
    let plane = node.management_plane.as_ref().unwrap();
    let current = state.peering_approval(&key).unwrap();
    let revoke = scope.approval(1, current.op, false).unwrap();
    let op = super::super::tests::op(
        plane.signer.as_ref().unwrap(),
        plane.state.next_root_sequence().unwrap(),
        Action::PeeringApproval(revoke),
        vec![],
    );
    let mut short = grant.clone();
    short.expires = WALL + 50;
    let short = short.sign(plane.signer.as_ref().unwrap()).unwrap();
    let renewal = Packet {
        network: LOCAL,
        epoch: 1,
        round: 1,
        message: Message::TransitRenew {
            request_id: [1; 16],
            prior: Box::new(short.clone()),
        },
    }
    .encode()
    .unwrap();
    assert!(Packet::decode(&renewal[..renewal.len() - 1]).is_err());
    assert!(matches!(
        node.receive_management(node.id(), &renewal, WALL + 8, 8000),
        Err(Error::Rpc(RpcFailure::TransitRenewalDenied))
    ));
    let link = lab.nodes[1]
        .peering
        .dynamic_links
        .values_mut()
        .next()
        .unwrap();
    link.transit_grants.push(short.clone().verify().unwrap());
    lab.pump(8000, 10_000);
    let renewed = &lab.nodes[1]
        .peering
        .dynamic_links
        .values()
        .next()
        .unwrap()
        .transit_grants[0];
    assert!(renewed.expires > short.expires);
    renewed
        .authorize(
            &expected,
            holder,
            scope.peering(),
            source.addr(),
            destination.addr(),
            short.expires,
        )
        .unwrap();
    let node = &mut lab.nodes[0];
    node.submit_config(op, WALL + 10, 10_000).unwrap();
    lab.pump(10_000, 12_000);
    let node = &mut lab.nodes[0];
    assert!(matches!(
        node.receive_management(holder, &renewal, WALL + 12, 12_000),
        Err(Error::Rpc(RpcFailure::TransitApprovalDenied))
    ));
    expected.revision = scope
        .approved_revision(node.authorized_config().unwrap())
        .ok();
    assert!(query(&expected).is_err());
    assert!(matches!(
        node.issue_transit_grant(holder, scope, WALL + 12, 12_000),
        Err(Error::Rpc(RpcFailure::TransitApprovalDenied))
    ));
}
