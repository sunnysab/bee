#![no_main]
//! management parsers and recovery images; fixtures contain public keys and invalid zero signatures.
use bee_core::{
    identity::node_id,
    ipam,
    management::{
        self, Action, AddMember, AddressClaimKind, Commit, Op, OperationClaims, PERMANENT,
    },
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const NET: [u8; 6] = [7; 6];
// RFC 8032 public verification key only; no private fixture material is used.
const ROOT: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const REALM: management::RealmId = management::RealmId::new([1; 16]).unwrap();
const WALL: u64 = 1_800_000_000;
static GOVERNANCE: LazyLock<management::State> =
    LazyLock::new(|| management::State::new(NET, ROOT, 1).unwrap());
static SEEDS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let owner = node_id(&ROOT);
    let op = Op {
        claims: OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: 1,
            issued: WALL,
            expires: PERMANENT,
            capability_proof: bee_core::management::OpId::NONE,
            parents: vec![],
        },
        author_public: ROOT,
        action: Action::AddMember(AddMember {
            group: None,
            node: owner,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        signature: [0; 64],
    };
    let commit = Commit {
        op: op.clone(),
        seq: 1,
        previous: management::CommitId::EMPTY,
        committed_at: WALL,
        signature: [0; 64],
    };
    let claim = ipam::AddressClaim {
        network: NET,
        realm: REALM,
        pool: [2; 16].try_into().unwrap(),
        node: owner,
        address: "10.0.0.1".parse().unwrap(),
        kind: AddressClaimKind::Dynamic,
        policy_epoch: 1,
        generation: 1,
        valid_until: WALL + 30,
        authority_proof: management::OpId::from_bytes([3; 32]).into(),
        author_public: ROOT,
        signature: [0; 64],
    };
    vec![
        op.encode().unwrap(),
        commit.encode().unwrap(),
        claim.encode().unwrap(),
        GOVERNANCE.encode_store().unwrap(),
        ipam::State::new(NET, owner, REALM)
            .unwrap()
            .encode_store()
            .unwrap(),
    ]
});

fn check(data: &[u8]) {
    if let Ok(op) = Op::decode(data) {
        assert_eq!(Op::decode(&op.encode().unwrap()).unwrap(), op);
    }
    if let Ok(commit) = Commit::decode(data) {
        assert_eq!(Commit::decode(&commit.encode().unwrap()).unwrap(), commit);
        let mut state = (*GOVERNANCE).clone();
        let _ = state.accept(commit);
    }
    if let Ok(claim) = ipam::AddressClaim::decode(data) {
        assert_eq!(
            ipam::AddressClaim::decode(&claim.encode().unwrap()).unwrap(),
            claim
        );
        let _ = claim.verify();
    }
    if let Ok(state) = management::State::decode_store(data, NET, ROOT, 1) {
        let encoded = state.encode_store().unwrap();
        let restored = management::State::decode_store(&encoded, NET, ROOT, 1).unwrap();
        assert_eq!(state.head(), restored.head());
        assert_eq!(state.digest().unwrap(), restored.digest().unwrap());
    }
    let owner = node_id(&ROOT);
    if let Ok(state) = ipam::State::decode_store(data, &GOVERNANCE, owner, REALM, WALL, 0) {
        let encoded = state.encode_store().unwrap();
        assert!(ipam::State::decode_store(&encoded, &GOVERNANCE, owner, REALM, WALL, 0).is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    // Structured mutation reaches canonical bodies and valid empty recovery images without keys.
    let seed = usize::from(data.first().copied().unwrap_or(0)) % SEEDS.len();
    let mut candidate = SEEDS[seed].clone();
    let offset = usize::from(u16::from_be_bytes([
        data.get(1).copied().unwrap_or(0),
        data.get(2).copied().unwrap_or(0),
    ]));
    let length = candidate.len();
    for (index, byte) in data.get(3..).unwrap_or(&[]).iter().enumerate() {
        candidate[(offset + index) % length] ^= byte;
    }
    check(&candidate);
});
