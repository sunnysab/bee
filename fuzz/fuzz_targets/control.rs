#![no_main]
//! Arbitrary payloads and envelopes plus structured valid payloads from small seeds.
use bee_core::control::{Envelope, Payload};
use bee_core::identity::Trust;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const SIGNED_ACK_V02: &[u8] = include_bytes!("../corpus/control/ack_signed_v02.bin");
const WALL: u64 = 1_700_000_000;

// Verify the committed ACK once, not on every arbitrary input. Its signer is test-only.
static TRUST: LazyLock<Trust> = LazyLock::new(|| {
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
    assert!(Envelope::decode(SIGNED_ACK_V02, &trust, WALL).is_ok());
    trust
});

fn word(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([
        data.get(offset).copied().unwrap_or(0),
        data.get(offset + 1).copied().unwrap_or(0),
    ])
}

fn path(data: &[u8]) -> [u8; 16] {
    let mut path = [0x5a; 16];
    path[..2].copy_from_slice(&word(data, 0).to_be_bytes());
    path
}

fn valid_payload(data: &[u8]) -> Payload {
    match data.first().copied().unwrap_or(0) % 2 {
        0 => Payload::Ack {
            id: path(data),
            stage: u8::from(word(data, 2) > 0),
        },
        _ => Payload::Ready {
            path: path(data),
            generation: u32::from(word(data, 2)) | 1,
            lease: 5 + word(data, 4) % 596,
            request_id: path(&data[1..]),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    let code = data.first().copied().unwrap_or(0);
    let body = data.get(1..).unwrap_or(&[]);
    if let Ok(payload) = Payload::decode(code, body) {
        let reencoded = payload.encode().expect("decoded payload re-encodes");
        assert_eq!(Payload::decode(code, &reencoded).unwrap(), payload);
    }

    let payload = valid_payload(data);
    let encoded = payload.encode().expect("structured payload encodes");
    let decoded = Payload::decode(payload.code(), &encoded).expect("structured payload decodes");
    assert_eq!(decoded, payload);
    assert_eq!(decoded.encode().unwrap(), encoded);

    if Envelope::decode(data, &TRUST, WALL).is_ok()
        && let Ok(forwarded) = Envelope::forward(data)
    {
        assert_eq!(&forwarded[7..], &data[7..]);
        Envelope::decode(&forwarded, &TRUST, WALL).expect("only HopLimit changed");
    }
});
