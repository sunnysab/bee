#![no_main]
//! Pre-auth fragment bytes may be decoded, but cannot construct the private authenticated token.
use bee_wire::fragment::FragmentHeader;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok((header, chunk)) = FragmentHeader::decode(data) {
        assert_eq!(header.encode(chunk).unwrap(), data);
        assert!(chunk.len() <= 65535);
    }
    for budget in [1200, 1452, 1472] {
        if let Ok(plan) = bee_core::packetizer::packetize(data, budget, true, 0) {
            assert!(!plan.is_empty() && plan.len() <= 64);
            assert!(plan.iter().all(|(_, body)| body.len() + 44 <= budget));
        }
    }
});
