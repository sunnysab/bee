#![no_main]
//! DATA header decode and frame classification must never panic on arbitrary bytes.
use libfuzzer_sys::fuzz_target;
use mesh_wire::{DATA_PREFIX, DataHeader, FrameKind, classify, classify_with_stun};

fuzz_target!(|data: &[u8]| {
    let _ = DataHeader::decode(data);
    let _ = mesh_wire::fragment::FragmentHeader::decode(data);
    let _ = mesh_wire::cookie::Retry::decode(data);
    let _ = mesh_wire::envelope::SignedFrame::decode(data, mesh_wire::envelope::STREAM_MAX);
    let _ = mesh_wire::stun::binding_response(data);
    let _ = classify(data);
    let _ = classify_with_stun(data, Some(&[7; 12]));
    // Prefix separation: the 0x11 DATA prefix always wins.
    if data.first() == Some(&DATA_PREFIX) {
        assert_eq!(classify(data), FrameKind::Data);
    }
});
