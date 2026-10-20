#![no_main]
//! Payload parsing and signed-envelope parsing have independent entry points.
use libfuzzer_sys::fuzz_target;
use mesh_core::control::{Envelope, Payload};
use mesh_core::identity::Trust;

fuzz_target!(|data: &[u8]| {
    let code = data.first().copied().unwrap_or(0);
    let body = data.get(1..).unwrap_or(&[]);
    if let Ok(payload) = Payload::decode(code, body) {
        let reencoded = payload.encode().expect("decoded payload re-encodes");
        assert_eq!(Payload::decode(code, &reencoded).unwrap(), payload);
    }

    // The public ACK-vector signer is a test-only allowlisted identity.
    // The full signed seed reaches successful verification, not just early rejection.
    let mut trust = Trust::new([0x11; 32]);
    trust.add(
        [
            0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe, 0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b,
            0xc0, 0x99, 0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f, 0x1d, 0xdc, 0x86, 0x64,
            0x12, 0x55, 0x31, 0xb8,
        ],
        false,
        true,
    );
    if Envelope::decode(data, &trust, 1_700_000_000).is_ok()
        && let Ok(forwarded) = Envelope::forward(data)
    {
        assert_eq!(&forwarded[7..], &data[7..]);
        Envelope::decode(&forwarded, &trust, 1_700_000_000).expect("only HopLimit changed");
    }
});
