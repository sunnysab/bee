use bee_wire::control::{Candidate, PUNCH_FINAL_REQUEST, Payload};

fn candidate(id: u32) -> Candidate {
    Candidate {
        id,
        family: 4,
        transport: 1,
        kind: 1,
        priority: 100,
        port: 4566 + id as u16,
        ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1],
    }
}

fn punch(phase: u8, count: u32) -> Payload {
    Payload::Punch {
        id: [0xab; 16],
        generation: 1,
        announcement: 2,
        expires: 3,
        phase,
        entries: (1..=count).map(candidate).collect(),
        drift_challenge: None,
    }
}

#[test]
fn punch_vector_freezes_the_bounded_unicast_contract() {
    let payload = punch(0, 1);
    let mut expected = vec![0xab; 16];
    expected.extend([0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 2]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 3]);
    expected.extend([0, 1, 0, 0, 0, 1, 4, 1, 1, 0, 100, 0x11, 0xd7]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]);
    expected.extend([0, 0]); // Empty extension block.
    assert_eq!(expected.len(), 71);
    assert_eq!(payload.code(), 0x15);
    assert!(!payload.needs_ack());
    assert!(payload.path().is_none());
    assert_eq!(payload.encode().unwrap(), expected);
    for phase in 0..=PUNCH_FINAL_REQUEST {
        for count in 1..=4 {
            let payload = punch(phase, count);
            let bytes = payload.encode().unwrap();
            assert_eq!(bytes.len(), 44 + count as usize * 27);
            assert_eq!(Payload::decode(0x15, &bytes).unwrap(), payload);
        }
    }
}

#[test]
fn punch_rejects_invalid_fields_truncation_and_extra_bytes() {
    let good = punch(0, 1).encode().unwrap();
    for end in 0..good.len() {
        assert!(Payload::decode(0x15, &good[..end]).is_err(), "length {end}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert!(Payload::decode(0x15, &extra).is_err());
    for (offset, length) in [(0, 16), (16, 8), (24, 8), (32, 8)] {
        let mut bad = good.clone();
        bad[offset..offset + length].fill(0);
        assert!(Payload::decode(0x15, &bad).is_err());
    }
    for (offset, value) in [(40, PUNCH_FINAL_REQUEST + 1), (41, 0), (41, 5), (47, 2)] {
        let mut bad = good.clone();
        bad[offset] = value;
        assert!(Payload::decode(0x15, &bad).is_err(), "field {offset}");
    }
    assert!(punch(0, 0).encode().is_err());
    assert!(punch(0, 5).encode().is_err());
    let mut duplicate = punch(0, 2).encode().unwrap();
    duplicate[69..73].copy_from_slice(&1u32.to_be_bytes());
    assert!(Payload::decode(0x15, &duplicate).is_err());
}
