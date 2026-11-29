#![no_main]
//! DATA header decode and frame classification must never panic on arbitrary bytes.
//! Structured valid frames are also fed back through the production encoders and parsers.
use bee_wire::stun::{BindingSuccess, binding_request, binding_response, binding_success};
use bee_wire::{
    DATA_PREFIX, DataHeader, FrameKind, HEADER_LEN, MIN_LEN, classify, classify_with_stun,
};
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv6Addr, SocketAddr};

fn structured(data: &[u8]) {
    let mut seed = [0; 12];
    let len = data.len().min(seed.len());
    seed[..len].copy_from_slice(&data[..len]);
    let port = u16::from_be_bytes([seed[9], seed[10]]).max(1);
    let header = DataHeader {
        ttl: seed[8].max(1),
        label: port,
        counter: u64::from_be_bytes(seed[..8].try_into().unwrap()),
    };
    let mut frame = [0; MIN_LEN];
    frame[..HEADER_LEN]
        .copy_from_slice(&header.encode_prefix().expect("structured header encodes"));
    assert_eq!(DataHeader::decode(&frame), Ok(header));
    assert_eq!(classify(&frame), FrameKind::Data);

    let transaction = seed;
    assert_eq!(classify(&binding_request(&transaction)), FrameKind::Stun);
    let address = if seed[11] & 1 == 0 {
        SocketAddr::from(([192, 0, 2, 1], port))
    } else {
        SocketAddr::from((Ipv6Addr::LOCALHOST, port))
    };
    let response = binding_success(&transaction, address);
    assert_eq!(
        binding_response(&response),
        Ok(BindingSuccess {
            transaction,
            address
        })
    );
    assert_eq!(
        classify_with_stun(&response, Some(&transaction)),
        FrameKind::Stun
    );
    assert_ne!(classify(&response), FrameKind::Stun);
}

fuzz_target!(|data: &[u8]| {
    let _ = DataHeader::decode(data);
    let _ = bee_wire::fragment::FragmentHeader::decode(data);
    let _ = bee_wire::cookie::Retry::decode(data);
    let _ = bee_wire::envelope::SignedFrame::decode(data, bee_wire::envelope::STREAM_MAX);
    let _ = bee_wire::stun::binding_response(data);
    let _ = classify(data);
    let _ = classify_with_stun(data, Some(&[7; 12]));
    // Prefix separation: the 0x11 DATA prefix always wins.
    if data.first() == Some(&DATA_PREFIX) {
        assert_eq!(classify(data), FrameKind::Data);
    }

    structured(data);
});
