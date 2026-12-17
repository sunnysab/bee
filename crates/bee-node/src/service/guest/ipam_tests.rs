//! Per-cap allocation facts and actual Guest-side owned TUN routes, never ordinary membership.
use bee_core::{
    identity::{Identity, node_id},
    ipam::{self, Allocation},
    management::{
        self, Action, AddMember, GrantCapability, PERMANENT, PoolKind, Scope, SetGuestPolicy,
        SetIpPool,
    },
    membership::{Members, Ticket, TicketClaims},
    service::{
        Record,
        channel::GuestVerifier,
        grant::{Consent, Grant},
        guest,
        leaf::{Endpoint, Mapping},
        policy,
    },
};
use bee_platform::host::guest::Network;
use bee_platform::tun;
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const NET: [u8; 6] = [0x5a; 6];
const WALL: u64 = 1_700_000_000;

fn fixture(name: &str) -> Record {
    let line = include_str!("../../../../../crates/bee-core/tests/data/service-objects.txt")
        .lines()
        .find(|line| line.starts_with(&format!("{name} ")))
        .unwrap();
    let hex = line.split_whitespace().nth(2).unwrap();
    Record::decode(
        &(0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

fn owner() -> Identity {
    // Public test-vector signing seed; keep a freshly generated, valid Noise key pair.
    let mut bytes = Vec::new();
    Identity::generate()
        .unwrap()
        .write_private(&mut bytes)
        .unwrap();
    bytes[4..36].fill(0x42);
    let mut hash = Sha256::new();
    hash.update(b"mesh-private-identity-v1\0");
    hash.update(&bytes[..100]);
    bytes[100..].copy_from_slice(&hash.finalize());
    Identity::read_private(&mut bytes.as_slice()).unwrap()
}

fn seal(state: &mut management::State, root: &Identity, sequence: &mut u64, action: Action) {
    *sequence += 1;
    let proposal = management::Op::signed(
        root,
        management::OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: *sequence,
            issued: WALL,
            expires: PERMANENT,
            capability_proof: bee_core::management::OpId::NONE,
            parents: vec![],
        },
        action,
    )
    .unwrap();
    let commit = state.prepare(proposal, root, WALL).unwrap();
    state.accept(commit).unwrap();
}

#[test]
#[ignore = "requires scripts/owned-netns-test.py inside an owned user/network namespace"]
fn actual_per_cap_guest_withdrawal_keeps_the_other_cap_routes() {
    assert_eq!(std::env::var("BEE_TEST_OWNED_KERNEL").as_deref(), Ok("1"));
    let pid = std::env::var("BEE_TEST_OWNED_ROUTES_PID")
        .unwrap()
        .parse()
        .unwrap();
    let inode = std::env::var("BEE_TEST_OWNED_ROUTES_INODE")
        .unwrap()
        .parse()
        .unwrap();
    let owner = owner();
    let root = Identity::generate().unwrap();
    let member_root = Identity::generate().unwrap();
    let mut members = Members::new(NET, vec![member_root.public()]).unwrap();
    members
        .apply(
            Ticket::sign(
                TicketClaims {
                    network: NET,
                    subject: owner.public(),
                    revision: 7,
                    not_before: WALL - 1,
                    expires: PERMANENT,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                &member_root,
            )
            .unwrap(),
            WALL,
            0,
        )
        .unwrap();
    let mut policy = policy::State::new(NET).unwrap();
    for name in ["epoch", "guest_to_member", "member_to_guest"] {
        policy.accept(fixture(name), &members, WALL, 0).unwrap();
    }
    let grant_record = fixture("grant");
    let grant_id = grant_record.id().unwrap();
    let grant = Grant::decode_body(&grant_record.body, NET).unwrap();
    let mut guests = guest::State::new(NET).unwrap();
    guests.accept(grant_record, &members, WALL, 0).unwrap();
    let consent = fixture("consent");
    let local = Consent::decode_body(&consent.body).unwrap().local_service;
    guests.accept(consent, &members, WALL, 0).unwrap();
    let mut governance = management::State::new(NET, root.public(), 1).unwrap();
    let mut sequence = 0;
    seal(
        &mut governance,
        &root,
        &mut sequence,
        Action::AddMember(AddMember {
            group: None,
            node: owner.id(),
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
    );
    seal(
        &mut governance,
        &root,
        &mut sequence,
        Action::GrantCapability(GrantCapability {
            subject: management::principal_id(&owner.public()),
            mask: management::MANAGE_ACL | management::ALLOCATE_ADDRESSES,
            scope: Scope::Network,
            not_before: WALL,
            expires: PERMANENT,
        }),
    );
    for cap in &grant.capabilities {
        seal(
            &mut governance,
            &root,
            &mut sequence,
            Action::SetGuestPolicy(SetGuestPolicy {
                resource: cap.resource.try_into().unwrap(),
                enabled: true,
                max_lease_secs: 86_400,
            }),
        );
    }
    for (pool, address, prefix_len) in [([91; 16], "10.90.0.0", 24), ([92; 16], "fd90::", 64)] {
        seal(
            &mut governance,
            &root,
            &mut sequence,
            Action::SetIpPool(SetIpPool {
                pool: pool.try_into().unwrap(),
                realm: [1; 16].try_into().unwrap(),
                address: address.parse().unwrap(),
                prefix_len,
                kind: PoolKind::Guest,
                lease_secs: 300,
            }),
        );
    }
    let governance = Arc::new(governance);
    let version = Arc::new(AtomicU64::new(1));
    guests.set_management_limit(
        governance.clone(),
        Arc::new(AtomicBool::new(true)),
        version.clone(),
    );
    let first = guests
        .allocation_lease(grant_id, 0, &members, &mut policy, WALL, 0)
        .unwrap();
    let second = guests
        .allocation_lease(grant_id, 1, &members, &mut policy, WALL, 0)
        .unwrap();
    assert_eq!(first.node(), second.node());
    assert_ne!(first.proof(), second.proof());
    let mut addresses = ipam::State::new(NET, owner.id(), [1; 16].try_into().unwrap()).unwrap();
    addresses.set_guest_leases(vec![first, second]).unwrap();
    for lease in [first, second] {
        for pool in [[91; 16], [92; 16]] {
            addresses
                .propose(
                    &owner,
                    &governance,
                    Allocation {
                        pool: pool.try_into().unwrap(),
                        authority_proof: lease.proof(),
                    },
                    Some(lease.node()),
                    WALL,
                    0,
                )
                .unwrap();
        }
    }
    let claims = addresses.signed_claims();
    addresses = ipam::State::new(NET, owner.id(), [1; 16].try_into().unwrap()).unwrap();
    addresses.set_guest_leases(vec![first, second]).unwrap();
    for claim in claims {
        let mut fields = claim.fields();
        if fields.authority_proof == first.proof() {
            fields.valid_until = WALL + 10;
        }
        addresses
            .accept(
                ipam::AddressClaim::signed(&owner, fields).unwrap(),
                &governance,
                WALL,
                0,
            )
            .unwrap();
    }
    addresses.tick(&governance, WALL, 2000).unwrap();
    assert_eq!(addresses.active().len(), 4);
    let mut contexts = Vec::new();
    let mut mappings = Vec::new();
    for index in 0..2 {
        let mut context = GuestVerifier::new(&mut guests, &members, &mut policy)
            .authorize(
                grant_id,
                index,
                if index == 1 { Some(local) } else { None },
                WALL,
                2000,
            )
            .unwrap();
        context
            .bind_ipam(&addresses, &governance, WALL, 2000)
            .unwrap();
        mappings.push(Mapping::new(&context).unwrap());
        contexts.push(context);
    }
    assert_ne!(mappings[0].guest4(), mappings[1].guest4());
    assert_ne!(mappings[0].guest6(), mappings[1].guest6());
    assert!(
        members
            .get(&node_id(&grant.guest_public), WALL, 2000)
            .is_err()
    );
    assert!(
        governance
            .member(&node_id(&grant.guest_public), WALL)
            .is_none()
    );
    let _tun = tun::Tun::open_in_owned_namespace(pid, inode, "bee-guest0").unwrap();
    let mut first_network = Some(Network::open(pid, inode, mappings[0], Endpoint::Guest).unwrap());
    let _second_network = Network::open(pid, inode, mappings[1], Endpoint::Guest).unwrap();
    let inspect = || {
        tun::in_owned_namespace(pid, inode, move || {
            let output = Command::new("timeout")
                .args(["5s", "ip", "-j", "address", "show", "dev", "bee-guest0"])
                .output()?;
            if !output.status.success() {
                return Err(bee_core::Error::Invalid(
                    "MANAGEMENT_GUEST_KERNEL_INSPECTION",
                ));
            }
            serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .map_err(|_| bee_core::Error::Invalid("MANAGEMENT_GUEST_KERNEL_JSON"))
        })
        .unwrap()
    };
    let before = inspect();
    println!("MANAGEMENT_GUEST_KERNEL_BOTH:{before}");
    let locals: Vec<IpAddr> = before[0]["addr_info"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|address| address["local"].as_str())
        .map(|address| address.parse().unwrap())
        .collect();
    for mapping in &mappings {
        assert!(
            locals.contains(&mapping.guest4().into()) && locals.contains(&mapping.guest6().into())
        );
    }
    // Explicit clock boundary; the Linux address removals below are real, not simulated.
    addresses.tick(&governance, WALL + 11, 2010).unwrap();
    version.fetch_add(1, Ordering::AcqRel);
    assert!(
        contexts[0]
            .bind_ipam(&addresses, &governance, WALL, 2010)
            .is_err()
    );
    drop(first_network.take());
    let after = inspect();
    println!("MANAGEMENT_GUEST_KERNEL_FIRST_RETIRED:{after}");
    let locals: Vec<IpAddr> = after[0]["addr_info"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|address| address["local"].as_str())
        .map(|address| address.parse().unwrap())
        .collect();
    assert!(
        !locals.contains(&mappings[0].guest4().into())
            && !locals.contains(&mappings[0].guest6().into())
    );
    assert!(
        locals.contains(&mappings[1].guest4().into())
            && locals.contains(&mappings[1].guest6().into())
    );
    assert!(
        addresses
            .guest_addresses(
                first.proof(),
                first.node(),
                first.allocator(),
                &governance,
                WALL + 11
            )
            .is_err()
    );
    addresses
        .guest_addresses(
            second.proof(),
            second.node(),
            second.allocator(),
            &governance,
            WALL + 11,
        )
        .unwrap();
}
