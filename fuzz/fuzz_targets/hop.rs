#![no_main]
//! Fixed public test keys exercise ingress parsing and authentication-before-commit.
use libfuzzer_sys::fuzz_target;
use mesh_core::hop::{HopKey, IngressAuth, derive};
use mesh_wire::DataHeader;
use std::sync::{Arc, LazyLock};

const PATH: [u8; 16] = [0x33; 16];
static KEY: LazyLock<Arc<HopKey>> = LazyLock::new(|| {
    let (key, _) = derive(
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        &[0xaa; 32],
        &std::array::from_fn(|i| i as u8),
        &std::array::from_fn(|i| i as u8 + 32),
    )
    .expect("public HKDF fixture");
    Arc::new(key)
});

fn ingress() -> IngressAuth {
    IngressAuth::new(100, PATH, 1, Arc::clone(&KEY), 2048).expect("local test context")
}

fuzz_target!(|data: &[u8]| {
    let mut arbitrary = ingress();
    if let Ok(length) = arbitrary.verify(data) {
        assert_eq!(length + 16, data.len());
        assert!(arbitrary.verify(data).is_err());
    }

    // The E2E tag is deliberately a placeholder: this target checks only HopAuth.
    let mut frame = DataHeader {
        ttl: 8,
        label: 100,
        counter: 0,
    }
    .encode_prefix()
    .unwrap()
    .to_vec();
    if data.first().is_some_and(|byte| byte & 1 != 0) {
        frame[0] = mesh_wire::fragment::DATA_PREFIX;
    }
    frame.extend(&data[..data.len().min(4096)]);
    frame.extend([0; 16]);
    let expected_length = frame.len();
    let mut forged = frame.clone();
    forged[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
    forged.extend(KEY.tag(PATH, 1, &forged).unwrap());
    *forged.last_mut().unwrap() ^= 1; // Guaranteed invalid MAC for the large Counter.
    frame.extend(KEY.tag(PATH, 1, &frame).unwrap());

    let mut receiver = ingress();
    assert!(receiver.verify(&forged).is_err());
    assert_eq!(receiver.verify(&frame).unwrap(), expected_length);
    assert!(receiver.verify(&frame).is_err());
});
