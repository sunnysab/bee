#![no_main]
//! CONTROL payload and envelope decoding must never panic and must roundtrip.
use libfuzzer_sys::fuzz_target;
use mesh_core::control::{Envelope, Payload, UDP_MAX};
use mesh_core::identity::Trust;

fuzz_target!(|data: &[u8]| {
    let code = data.first().copied().unwrap_or(0);
    let body = data.get(1..).unwrap_or(&[]);
    if let Ok(payload) = Payload::decode(code, body) {
        let reencoded = payload.encode().expect("decoded payload re-encodes");
        assert_eq!(Payload::decode(code, &reencoded).unwrap(), payload);
    }

    // Bound the envelope input to the UDP frame limit; trust has no members.
    let bounded = &data[..data.len().min(UDP_MAX)];
    let trust = Trust::new([0u8; 32]);
    let _ = Envelope::decode(bounded, &trust, 0);
});
