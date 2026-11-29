#![no_main]
//! Mainline KRPC responses (peer and node records included), the 20-byte lookup key and the frozen
//! 100-byte `MDS1` discovery record must never panic, hang or allocate without bound on bytes a
//! peer or a DHT node chooses.
use libfuzzer_sys::fuzz_target;
use bee_node::connectivity::fuzzing::{decode_discovery_record, derive_discovery_key};

const NETWORK: [u8; 32] = [7; 32];

fuzz_target!(|data: &[u8]| {
    let _ = mainline::decode_krpc(data);
    let _ = mainline::Id::from_bytes(data);
    let _ = decode_discovery_record(data, NETWORK);
    // Every 32-byte string is a valid HMAC key; the derived key stays opaque.
    let mut secret = [0u8; 32];
    let known = data.len().min(32);
    secret[..known].copy_from_slice(&data[..known]);
    let _ = derive_discovery_key(&secret, NETWORK);
});
