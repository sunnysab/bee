use super::*;
use crate::{
    ipam::issuer::{GrantIssuer, GrantRequest, Limits, RevocationTarget},
    management::{PeeringApproval, PeeringObservationKey, PeeringObservationStore, PeeringVersion},
    membership::{Ticket, TicketClaims},
    peering::{
        AddressScope, GrantAddress, GrantPurpose, MemberGrant, NetworkPairId, Withdrawal,
        WithdrawalTarget,
    },
};
use std::path::PathBuf;

struct Fixture {
    lab: Lab,
    ipam: State,
    ticket: Ticket,
    observations: PeeringObservationStore,
    key: PeeringObservationKey,
    grant: MemberGrant,
    signer: Identity,
    authorities: [[u8; 32]; 1],
    path: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let (mut lab, ipam, address) = peering_reserved_fixture();
        let key = PeeringObservationKey {
            publisher: NET,
            recipient: [7; 6],
            direction: GrantPurpose::PublisherToRecipient,
            scope: [3; 32],
        };
        let mut seq = 101;
        seal(
            &mut lab.gov,
            &mut seq,
            Action::PeeringApproval(PeeringApproval {
                import_key: key.digest().unwrap(),
                generation: 1,
                version: 1,
                digest: [4; 32],
                limits: [5; 32],
                expected_op: crate::management::OpId::NONE,
                enabled: true,
            }),
        );
        let mut observations = PeeringObservationStore::new();
        observations
            .observe(
                key,
                PeeringVersion {
                    generation: 1,
                    version: 1,
                },
                [4; 32],
                &lab.gov,
            )
            .unwrap();
        let signer = root();
        let ticket = Ticket::sign(
            TicketClaims {
                network: NET,
                subject: host().public(),
                revision: 1,
                not_before: NOW - 1,
                expires: NOW + 500,
                relay: true,
                data: true,
                revoked: false,
            },
            &root(),
        )
        .unwrap();
        let grant = MemberGrant {
            publisher: NET,
            recipient: [7; 6],
            audience: [3; 32],
            declaration: [4; 32],
            subject: host().public(),
            issuer: signer.public(),
            generation: 1,
            version: 1,
            ticket_revision: 1,
            sequence: 1,
            not_before: NOW,
            expires: NOW + 300,
            purpose: GrantPurpose::PublisherToRecipient,
            addresses: vec![GrantAddress {
                address,
                generation: 1,
                expires: NOW + 600,
            }],
            signature: [0; 64],
        };
        let path = std::env::temp_dir().join(format!(
            "bee-issuer-{:032x}",
            u128::from_be_bytes(crate::random().unwrap())
        ));
        Self {
            lab,
            ipam,
            ticket,
            observations,
            key,
            grant,
            signer,
            authorities: [root().public()],
            path,
        }
    }
    fn open(&self, max_revocations: usize) -> GrantIssuer {
        GrantIssuer::open(
            &self.path,
            Limits {
                network: NET,
                max_revocations,
                initialize: true,
            },
        )
        .unwrap()
    }
    fn request(&self) -> GrantRequest<'_> {
        GrantRequest {
            ipam: &self.ipam,
            governance: &self.lab.gov,
            ticket: &self.ticket,
            ticket_authorities: &self.authorities,
            observations: &self.observations,
            observation_key: self.key,
            gateway: peer().id(),
            pair: NetworkPairId::derive(NET, &[1; 32], [7; 6], &[2; 32]).unwrap(),
            grant: self.grant.clone(),
            signer: &self.signer,
            wall: NOW,
        }
    }
    fn withdrawal(&self, target: WithdrawalTarget) -> Withdrawal {
        Withdrawal {
            pair: NetworkPairId::derive(NET, &[1; 32], [7; 6], &[2; 32]).unwrap(),
            target,
            generation: 1,
            sequence: 1,
            issuer: [0; 32],
            scope: AddressScope::default(),
            signature: [0; 64],
        }
        .sign(&self.signer)
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[test]
fn peering_issuer_success_and_restart() {
    let f = Fixture::new();
    let mut issuer = f.open(8);
    let signed = issuer.issue(f.request()).unwrap();
    assert_ne!(signed.signature, [0; 64]);
    crate::peering::verify_for_network(
        &signed,
        &crate::peering::GrantExpectation {
            publisher: signed.publisher,
            recipient: signed.recipient,
            audience: signed.audience,
            declaration: signed.declaration,
            subject: signed.subject,
            issuer: signed.issuer,
            generation: signed.generation,
            version: signed.version,
            purpose: signed.purpose,
        },
        NOW,
    )
    .unwrap();
    drop(issuer);
    let mut issuer = f.open(8);
    assert_eq!(issuer.next_sequence().unwrap(), signed.sequence + 1);
    assert!(issuer.issue(f.request()).is_err());
    assert!(
        issuer
            .occupancy()
            .check_release(REALM, signed.addresses[0].address, NOW + 1)
            .is_err()
    );
    assert!(
        issuer
            .occupancy()
            .check_release(REALM, signed.addresses[0].address, signed.expires)
            .is_ok()
    );
}

#[test]
fn peering_issuer_ticket_owner_and_reservation_checks() {
    let mut f = Fixture::new();
    let mut issuer = f.open(8);
    f.ticket = Ticket::sign(
        TicketClaims {
            relay: false,
            ..f.ticket.claims.clone()
        },
        &root(),
    )
    .unwrap();
    assert!(issuer.issue(f.request()).is_err());
    f.ticket = Ticket::sign(
        TicketClaims {
            relay: true,
            subject: peer().public(),
            ..f.ticket.claims.clone()
        },
        &root(),
    )
    .unwrap();
    assert!(matches!(
        issuer.issue(f.request()),
        Err(Error::Invalid("PEERING_BAD_ISSUER_TICKET"))
    ));
    f.grant.subject = peer().public();
    assert!(matches!(
        issuer.issue(f.request()),
        Err(Error::Invalid("PEERING_ADDRESS_OWNER"))
    ));
    f.ticket = Ticket::sign(
        TicketClaims {
            subject: host().public(),
            ..f.ticket.claims.clone()
        },
        &root(),
    )
    .unwrap();
    f.grant.subject = host().public();
    f.grant.addresses[0].address = "10.0.0.61".parse().unwrap();
    f.lab = lab();
    let mut seq = 101;
    seal(
        &mut f.lab.gov,
        &mut seq,
        Action::PeeringApproval(PeeringApproval {
            import_key: f.key.digest().unwrap(),
            generation: 1,
            version: 1,
            digest: [4; 32],
            limits: [5; 32],
            expected_op: crate::management::OpId::NONE,
            enabled: true,
        }),
    );
    let mut state = State::new(NET, host().id(), REALM).unwrap();
    let mut input = fields(&f.lab.gov, POOL4, host().id(), "10.0.0.61");
    input.authority_proof = f.lab.host_cap.into();
    state
        .accept(
            AddressClaim::signed(&host(), input).unwrap(),
            &f.lab.gov,
            NOW,
            0,
        )
        .unwrap();
    state.tick(&f.lab.gov, NOW, OBSERVE_MS).unwrap();
    f.grant.addresses[0].generation = input.generation;
    f.grant.addresses[0].expires = input.valid_until;
    f.ipam = state;
    assert!(matches!(
        issuer.issue(f.request()),
        Err(Error::Invalid("PEERING_RESERVATION_REQUIRED"))
    ));
}

#[test]
fn peering_issuer_denial_and_persistence_failure() {
    let mut f = Fixture::new();
    let mut issuer = f.open(8);
    f.observations.deny(f.key, &f.lab.gov).unwrap();
    assert!(issuer.issue(f.request()).is_err());
    f.observations = PeeringObservationStore::new();
    f.observations
        .observe(
            f.key,
            PeeringVersion {
                generation: 1,
                version: 1,
            },
            [4; 32],
            &f.lab.gov,
        )
        .unwrap();
    std::fs::remove_file(&f.path).unwrap();
    std::fs::create_dir(&f.path).unwrap();
    assert!(issuer.issue(f.request()).is_err());
    assert!(issuer.issue(f.request()).is_err());
}

#[test]
fn peering_issuer_revocation_scopes_restart_and_capacity() {
    let f = Fixture::new();
    let pair = NetworkPairId::derive(NET, &[1; 32], [7; 6], &[2; 32]).unwrap();
    let mut issuer = f.open(3);
    for target in [
        WithdrawalTarget::Gateway(peer().id()),
        WithdrawalTarget::Issuer(f.signer.public()),
        WithdrawalTarget::Pair,
    ] {
        issuer.revoke(&f.withdrawal(target), &f.signer).unwrap();
        assert!(
            issuer
                .is_revoked(RevocationTarget { pair, target }, 1)
                .unwrap()
        );
    }
    assert!(issuer.issue(f.request()).is_err());
    assert!(
        issuer
            .revoke(
                &f.withdrawal(WithdrawalTarget::Gateway(host().id())),
                &f.signer
            )
            .is_err()
    );
    drop(issuer);
    let issuer = f.open(3);
    for target in [
        WithdrawalTarget::Gateway(peer().id()),
        WithdrawalTarget::Issuer(f.signer.public()),
        WithdrawalTarget::Pair,
    ] {
        assert!(
            issuer
                .is_revoked(RevocationTarget { pair, target }, 1)
                .unwrap()
        );
    }
}

#[test]
fn peering_issuer_rejects_unexpired_previous_holder() {
    let mut f = Fixture::new();
    let mut issuer = f.open(8);
    issuer.issue(f.request()).unwrap();
    let mut seq = 102;
    seal(
        &mut f.lab.gov,
        &mut seq,
        Action::ReleaseAddress(ReleaseAddress { claim: STATIC_A }),
    );
    seal(
        &mut f.lab.gov,
        &mut seq,
        Action::ReserveAddress(ReserveAddress {
            claim: STATIC_B,
            realm: REALM,
            pool: POOL4,
            node: peer().id(),
            address: f.grant.addresses[0].address,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: NOW + 600,
        }),
    );
    assert!(
        issuer
            .occupancy()
            .check_view(&f.lab.gov, &f.ipam, NOW + 1)
            .is_err()
    );
    f.ipam.tick(&f.lab.gov, NOW + 1, OBSERVE_MS + 1).unwrap();
    f.ipam
        .tick(&f.lab.gov, NOW + 1, OBSERVE_MS * 2 + 1)
        .unwrap();
    f.ticket = Ticket::sign(
        TicketClaims {
            subject: peer().public(),
            ..f.ticket.claims.clone()
        },
        &root(),
    )
    .unwrap();
    f.grant.subject = peer().public();
    f.grant.sequence = 2;
    let mut request = f.request();
    request.wall = NOW + 1;
    assert!(matches!(
        issuer.issue(request),
        Err(Error::Invalid("PEERING_ADDRESS_OCCUPIED"))
    ));
}

#[test]
fn peering_issuer_individual_revocations_stop_issue() {
    for kind in 0..3 {
        let f = Fixture::new();
        let mut issuer = f.open(3);
        let target = match kind {
            0 => WithdrawalTarget::Gateway(peer().id()),
            1 => WithdrawalTarget::Issuer(f.signer.public()),
            _ => WithdrawalTarget::Pair,
        };
        issuer.revoke(&f.withdrawal(target), &f.signer).unwrap();
        assert!(matches!(
            issuer.issue(f.request()),
            Err(Error::Rpc(crate::RpcFailure::PeeringRevoked))
        ));
    }
}

#[test]
fn peering_issuer_corrupt_image_is_rejected() {
    let f = Fixture::new();
    drop(f.open(3));
    let mut image = std::fs::read(&f.path).unwrap();
    image[12] ^= 1;
    std::fs::write(&f.path, image).unwrap();
    assert!(
        GrantIssuer::open(
            &f.path,
            Limits {
                network: NET,
                max_revocations: 3,
                initialize: false
            }
        )
        .is_err()
    );
}
