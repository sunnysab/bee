#![no_main]
//! DATA header decode and frame classification must never panic on arbitrary bytes.
use libfuzzer_sys::fuzz_target;
use mesh_wire::{DATA_PREFIX, DataHeader, FrameKind, classify};

fuzz_target!(|data: &[u8]| {
    let _ = DataHeader::decode(data);
    let _ = classify(data);
    // Prefix separation: the 0x11 DATA prefix always wins.
    if data.first() == Some(&DATA_PREFIX) {
        assert_eq!(classify(data), FrameKind::Data);
    }
});
