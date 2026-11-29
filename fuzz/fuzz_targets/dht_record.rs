#![no_main]
//! Mainline KRPC responses (peer and node records included), the 20-byte lookup key and the frozen
//! 100-byte `MDS1` discovery record must never panic, hang or allocate without bound on bytes a
//! peer or a DHT node chooses.
use bee_node::connectivity::fuzzing::{decode_discovery_record, derive_discovery_key};
use libfuzzer_sys::fuzz_target;
use mainline::{Id, Message};

const NETWORK: [u8; 32] = [7; 32];
const MDS1: &[u8; 100] = include_bytes!("../corpus/dht_record/mds1_record.bin");
const KRPC_PING: &[u8] = include_bytes!("../corpus/dht_record/krpc_ping_response.bin");
const KRPC_PEERS: &[u8] = include_bytes!("../corpus/dht_record/krpc_get_peers_response.bin");

fuzz_target!(|data: &[u8]| {
    let _ = mainline::decode_krpc(data);
    let _ = Id::from_bytes(data);
    let _ = decode_discovery_record(data, NETWORK);
    // Every 32-byte string is a valid HMAC key; the derived key stays opaque.
    let mut secret = [0u8; 32];
    let known = data.len().min(32);
    secret[..known].copy_from_slice(&data[..known]);
    let _ = derive_discovery_key(&secret, NETWORK);

    // The committed 100-byte record is a valid production `MDS1` file for this network.
    decode_discovery_record(MDS1, NETWORK).expect("MDS1 fixture decodes");
    let mut corrupt = *MDS1;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(decode_discovery_record(&corrupt, NETWORK).is_err());

    // A production-encoded KRPC fixture survives decode -> mutate -> encode -> decode.
    let fixture = if secret[4] & 1 == 0 {
        KRPC_PING
    } else {
        KRPC_PEERS
    };
    let mut message = Message::from_bytes(fixture).expect("KRPC fixture decodes");
    message.transaction_id = u32::from_be_bytes(secret[..4].try_into().unwrap());
    let encoded = message.to_bytes().expect("mutated fixture encodes");
    let decoded = Message::from_bytes(&encoded).expect("mutated fixture decodes");
    assert_eq!(decoded.transaction_id, message.transaction_id);
    // Decoded nodes carry fresh local timestamps, so compare the canonical wire form.
    assert_eq!(
        decoded.to_bytes().expect("decoded fixture re-encodes"),
        encoded
    );
});
