use bee_wire::control::*;
use proptest::prelude::*;

#[path = "control/golden.rs"]
mod golden;

fn request() -> Request {
    Request {
        path: [1; 16],
        generation: 7,
        epoch: [2; 16],
        source: [3; 32],
        target: [4; 32],
        hops: vec![[3; 32], [5; 32], [4; 32]],
        lease: 60,
        policy_hint: 0,
        frame_budget: bee_wire::DATA_FRAME_MIN as u16,
        family: 0,
    }
}

fn candidate(id: u32) -> Candidate {
    Candidate {
        id,
        family: 4,
        transport: 1,
        kind: 1,
        priority: 10,
        port: 4000,
        ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1],
    }
}

fn punch(phase: u8, drift_challenge: Option<[u8; 16]>) -> Payload {
    Payload::Punch {
        id: [1; 16],
        generation: 1,
        announcement: 1,
        expires: 1,
        phase,
        entries: vec![candidate(1)],
        drift_challenge,
    }
}

#[test]
fn punch_carries_the_drift_challenge() {
    for phase in [2, 3] {
        for challenge in [None, Some([7; 16])] {
            let payload = punch(phase, challenge);
            let bytes = payload.encode().unwrap();
            if challenge.is_none() {
                assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
            } else {
                assert_eq!(
                    &bytes[bytes.len() - 22..bytes.len() - 16],
                    &[0, 20, 0, 3, 0, 16]
                );
            }
            assert_eq!(Payload::decode(0x15, &bytes), Ok(payload));
        }
    }

    let mut short = punch(2, Some([7; 16])).encode().unwrap();
    short.pop();
    let end = short.len();
    short[end - 21..end - 19].copy_from_slice(&19u16.to_be_bytes());
    short[end - 17..end - 15].copy_from_slice(&15u16.to_be_bytes());
    assert_eq!(
        Payload::decode(0x15, &short),
        Err(ControlError::Extensions("drift challenge length"))
    );

    let mut duplicate = punch(2, Some([7; 16])).encode().unwrap();
    let end = duplicate.len();
    let tlv = duplicate[end - 20..].to_vec();
    duplicate[end - 22..end - 20].copy_from_slice(&40u16.to_be_bytes());
    duplicate.extend(tlv);
    assert_eq!(
        Payload::decode(0x15, &duplicate),
        Err(ControlError::Extensions("tlv type not ascending"))
    );

    let mut ack = Payload::Ack {
        id: [1; 16],
        stage: 0,
    }
    .encode()
    .unwrap();
    ack[17..19].copy_from_slice(&20u16.to_be_bytes());
    ack.extend(PUNCH_DRIFT_CHALLENGE_TLV.to_be_bytes());
    ack.extend(16u16.to_be_bytes());
    ack.extend([7; 16]);
    assert_eq!(
        Payload::decode(0x0f, &ack),
        Err(ControlError::Extensions("drift challenge requires punch"))
    );
}

#[test]
fn punch_rejects_a_drift_challenge_outside_phase_two_or_three() {
    for phase in [0, 1, 4] {
        let error = ControlError::Extensions("drift challenge requires phase 2 or 3");
        assert_eq!(punch(phase, Some([7; 16])).encode(), Err(error));
        let mut bytes = punch(2, Some([7; 16])).encode().unwrap();
        bytes[40] = phase;
        assert_eq!(Payload::decode(0x15, &bytes), Err(error));
    }
}

fn service_object(size: usize) -> Vec<u8> {
    let mut record = vec![0; size];
    record[..4].copy_from_slice(b"SERV");
    record[4] = 1;
    record
}

fn samples() -> Vec<Payload> {
    vec![
        Payload::ServiceObject {
            record: service_object(SERVICE_OBJECT_MIN),
            historical_ticket: None,
        },
        Payload::Signal {
            ticket: None,
            mode: bee_wire::control::SessionMode::EndToEnd,
            id: [1; 16],
            step: 1,
            cookie: [9; 16],
            noise: vec![2; 32],
        },
        Payload::SessionReady {
            id: [1; 16],
            epoch: [2; 16],
            hash: [3; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
        },
        Payload::Candidate {
            batch: 5,
            entries: vec![candidate(1), candidate(2)],
        },
        Payload::Probe {
            id: [1; 16],
            path: [0; 16],
            challenge: [3; 16],
            candidate: 9,
            mtu_blocked: false,
        },
        Payload::ProbeAck {
            id: [1; 16],
            path: [0; 16],
            challenge: [3; 16],
            candidate: 9,
            family: 6,
            port: 4000,
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        },
        Payload::Request(request()),
        Payload::Offer {
            ingress: bee_wire::control::IngressMode::TrustedLab,
            path: [1; 16],
            index: 4,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 7,
            action: 1,
            lease: 60,
            capacity: None,
        },
        Payload::Commit {
            path: [1; 16],
            generation: 7,
        },
        Payload::Ready {
            path: [1; 16],
            generation: 7,
            lease: 60,
            request_id: [6; 16],
        },
        Payload::Abort {
            path: [1; 16],
            generation: 7,
            reason: 2,
        },
        Payload::Release {
            path: [1; 16],
            generation: 7,
        },
        Payload::Refresh {
            path: [1; 16],
            generation: 7,
            lease: 60,
        },
        Payload::Ack {
            id: [0xaa; 16],
            stage: 0,
        },
        Payload::Error {
            id: [1; 16],
            path: [0; 16],
            reason: 5,
        },
        Payload::NodeAnnounce {
            noise_static: [7; 32],
            features: 0x0102_0304_0506_0708,
            relay: true,
            ttl: 3600,
        },
        Payload::LinkAnnounce {
            neighbor: [1; 32],
            link: [2; 16],
            status: 1,
            transport: 2,
            rtt: 12_000,
            loss: 500,
            cost: 3,
            ttl: 600,
        },
        Payload::ServiceAnnounce {
            service: [1; 16],
            instance: [2; 16],
            protocol: 1,
            port: 443,
            flags: 3,
            ttl: 900,
        },
        Payload::Autonomy {
            record: b"TOPO".to_vec(),
        },
        Payload::Route {
            record: b"ROUT".to_vec(),
        },
    ]
}

#[test]
fn management_is_bounded_unicast_without_automatic_ack_or_extensions() {
    use bee_wire::control::{MANAGEMENT_MESSAGE_MAX, MANAGEMENT_PAYLOAD_MAX};
    use bee_wire::envelope::{
        BODY_MIN, CONTROL_OVERHEAD, HEADER_LEN, Header, STREAM_PAYLOAD_MAX, SignedFrame, UDP_MAX,
        UDP_PAYLOAD_MAX,
    };

    assert_eq!(CONTROL_OVERHEAD, HEADER_LEN + BODY_MIN);
    assert_eq!(UDP_PAYLOAD_MAX, UDP_MAX - CONTROL_OVERHEAD);
    assert_eq!(UDP_PAYLOAD_MAX, 989);
    assert_eq!(STREAM_PAYLOAD_MAX, 65_324);
    assert_eq!(MANAGEMENT_PAYLOAD_MAX, UDP_PAYLOAD_MAX);
    assert_eq!(MANAGEMENT_MESSAGE_MAX, MANAGEMENT_PAYLOAD_MAX - 4);
    let payload = Payload::Management {
        message: vec![7; MANAGEMENT_MESSAGE_MAX],
    };
    let encoded = payload.encode().unwrap();
    assert_eq!(encoded.len(), MANAGEMENT_PAYLOAD_MAX);
    assert_eq!(payload.code(), 0x14);
    assert!(!payload.needs_ack());
    assert_eq!(payload.path(), None);
    assert_eq!(Payload::decode(0x14, &encoded).unwrap(), payload);
    let mut frame = Header {
        message_type: 0x14,
        hop_limit: 8,
        body_len: (BODY_MIN + encoded.len()) as u16,
        message_id: [1; 16],
    }
    .encode()
    .unwrap()
    .to_vec();
    frame.resize(HEADER_LEN + BODY_MIN + encoded.len(), 0);
    frame[HEADER_LEN + 64..HEADER_LEN + 96].fill(3);
    frame[HEADER_LEN + 120..HEADER_LEN + 122]
        .copy_from_slice(&(encoded.len() as u16).to_be_bytes());
    frame[HEADER_LEN + 122..HEADER_LEN + 122 + encoded.len()].copy_from_slice(&encoded);
    assert_eq!(frame.len(), UDP_MAX);
    assert!(SignedFrame::decode(&frame, UDP_MAX).is_ok());
    assert!(
        Payload::Management {
            message: Vec::new()
        }
        .encode()
        .is_err()
    );
    assert!(
        Payload::Management {
            message: vec![1; MANAGEMENT_MESSAGE_MAX + 1]
        }
        .encode()
        .is_err()
    );
    assert!(Payload::decode(0x14, &vec![0; MANAGEMENT_PAYLOAD_MAX + 1]).is_err());
    let mut short = Payload::Management { message: vec![1] }.encode().unwrap();
    for n in 0..short.len() {
        assert!(Payload::decode(0x14, &short[..n]).is_err());
    }
    short[3..5].copy_from_slice(&4u16.to_be_bytes());
    short.extend([0, 1, 0, 0]);
    assert!(matches!(
        Payload::decode(0x14, &short),
        Err(ControlError::Extensions(_))
    ));
}

#[test]
fn all_registered_codes_keep_their_numbers() {
    let expected = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x16,
    ];
    let mut codes: Vec<u8> = samples().iter().map(Payload::code).collect();
    codes.sort_unstable();
    assert_eq!(codes, expected);
    for code in expected {
        let sample = samples().into_iter().find(|p| p.code() == code).unwrap();
        let bytes = sample.encode().unwrap();
        assert_eq!(Payload::decode(code, &bytes).unwrap().code(), code);
    }
    for code in [0x00, 0x1a, 0xff] {
        assert_eq!(
            Payload::decode(code, &[0; 64]),
            Err(ControlError::UnknownCode(code)),
            "code {code:#04x}"
        );
    }
}

#[test]
fn path_mtu_report_round_trips() {
    let payload = Payload::PathMtuReport {
        path: [1; 16],
        generation: 1,
        capacity: 1400,
        reference: [2; 16],
    };
    let bytes = payload.encode().unwrap();
    assert_eq!(payload.code(), 0x17);
    assert!(!payload.needs_ack());
    assert_eq!(payload.path(), Some(([1; 16], 1)));
    assert_eq!(Payload::decode(0x17, &bytes).unwrap(), payload);
    for n in 0..bytes.len() {
        assert!(Payload::decode(0x17, &bytes[..n]).is_err());
    }
    let mut nil_path = bytes.clone();
    nil_path[..16].fill(0);
    assert!(Payload::decode(0x17, &nil_path).is_err());
    let mut nil_generation = bytes;
    nil_generation[16..20].fill(0);
    assert!(Payload::decode(0x17, &nil_generation).is_err());
}

#[test]
fn path_mtu_report_rejects_out_of_range_capacity() {
    for (capacity, valid) in [
        (1199u16, false),
        (1473, false),
        (0, true),
        (1200, true),
        (1472, true),
    ] {
        let payload = Payload::PathMtuReport {
            path: [1; 16],
            generation: 1,
            capacity,
            reference: [2; 16],
        };
        assert_eq!(payload.encode().is_ok(), valid, "capacity {capacity}");
        let mut bytes = Payload::PathMtuReport {
            path: [1; 16],
            generation: 1,
            capacity: 0,
            reference: [2; 16],
        }
        .encode()
        .unwrap();
        bytes[20..22].copy_from_slice(&capacity.to_be_bytes());
        assert_eq!(
            Payload::decode(0x17, &bytes).is_ok(),
            valid,
            "capacity {capacity}"
        );
    }
}

#[test]
fn request_carries_mtu_profile() {
    for family in [0, 4, 6] {
        let payload = Payload::Request(Request {
            family,
            ..request()
        });
        let bytes = payload.encode().unwrap();
        if family == 0 {
            assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
        } else {
            assert_eq!(&bytes[bytes.len() - 7..], &[0, 5, 0x80, 0x0b, 0, 1, family]);
        }
        assert_eq!(Payload::decode(payload.code(), &bytes).unwrap(), payload);
    }
    assert_eq!(
        Payload::Request(Request {
            family: 5,
            ..request()
        })
        .encode(),
        Err(ControlError::Invalid("family"))
    );
    let mut invalid = Payload::Request(Request {
        family: 4,
        ..request()
    })
    .encode()
    .unwrap();
    *invalid.last_mut().unwrap() = 5;
    assert_eq!(
        Payload::decode(6, &invalid),
        Err(ControlError::Extensions("mtu profile family"))
    );
}

#[test]
fn offer_carries_path_mtu() {
    for capacity in [None, Some(0), Some(1200), Some(1400), Some(1472)] {
        let payload = Payload::Offer {
            ingress: IngressMode::TrustedLab,
            path: [1; 16],
            index: 1,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity,
        };
        let bytes = payload.encode().unwrap();
        if let Some(capacity) = capacity {
            let mut expected = vec![0x80, 0x0c, 0, 2];
            expected.extend(capacity.to_be_bytes());
            assert!(bytes.ends_with(&expected));
        } else {
            assert_eq!(
                &bytes[bytes.len() - 23..bytes.len() - 17],
                &[0, 21, 0x80, 3, 0, 17]
            );
        }
        assert_eq!(Payload::decode(payload.code(), &bytes).unwrap(), payload);
    }
    for capacity in [1199u16, 1473] {
        let payload = Payload::Offer {
            ingress: IngressMode::TrustedLab,
            path: [1; 16],
            index: 1,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: Some(capacity),
        };
        let bytes = payload.encode().unwrap();
        assert_eq!(
            Payload::decode(7, &bytes),
            Err(ControlError::Extensions("path mtu range"))
        );
    }
}

#[test]
fn roundtrip_and_extensions_len() {
    let blocked = Payload::Probe {
        id: [1; 16],
        path: [2; 16],
        challenge: [3; 16],
        candidate: 0,
        mtu_blocked: true,
    };
    let mut bytes = blocked.encode().unwrap();
    assert_eq!(&bytes[52..], &[0, 4, 0, 5, 0, 0]);
    assert_eq!(Payload::decode_peering(0x04, &bytes), Ok(blocked));
    assert!(Payload::decode(0x04, &bytes).is_err());
    bytes[53] = 5;
    bytes[57] = 1;
    bytes.push(1);
    assert!(Payload::decode_peering(0x04, &bytes).is_err());
    for p in samples() {
        let b = p.encode().unwrap();
        assert_eq!(Payload::decode(p.code(), &b).unwrap(), p, "{p:?}");
        match &p {
            Payload::Ready { request_id, .. } => {
                assert_eq!(&b[b.len() - 22..b.len() - 20], &[0x00u8, 0x14]);
                assert_eq!(&b[b.len() - 20..b.len() - 18], &[0x80u8, 0x01]);
                assert_eq!(&b[b.len() - 18..b.len() - 16], &[0x00u8, 0x10]);
                assert_eq!(&b[b.len() - 16..], &request_id[..]);
            }
            Payload::Signal { mode, .. } => {
                assert_eq!(&b[b.len() - 7..], &[0, 5, 0x80, 2, 0, 1, *mode as u8])
            }
            Payload::Offer { .. } => {
                assert_eq!(&b[b.len() - 23..b.len() - 17], &[0, 21, 0x80, 3, 0, 17])
            }
            _ => assert_eq!(&b[b.len() - 2..], &[0u8, 0], "{p:?}"),
        }
        for n in 0..b.len() {
            assert!(Payload::decode(p.code(), &b[..n]).is_err(), "{p:?} {n}");
        }
        let mut long = b.clone();
        long.push(0);
        assert_eq!(
            Payload::decode(p.code(), &long),
            Err(ControlError::TrailingBytes)
        );
    }
}

#[test]
fn exact_layouts() {
    let ack = Payload::Ack {
        id: [0xaa; 16],
        stage: 0,
    };
    let mut expected = vec![0xaau8; 16];
    expected.extend([0, 0, 0]);
    assert_eq!(ack.encode().unwrap(), expected);

    let ready = Payload::Ready {
        path: [1; 16],
        generation: 0x0000_0007,
        lease: 0x003c,
        request_id: [6; 16],
    };
    let mut expected = vec![1u8; 16];
    expected.extend([0, 0, 0, 7, 0, 0x3c]);
    expected.extend([0, 0x14, 0x80, 0x01, 0, 0x10]);
    expected.extend([6u8; 16]);
    assert_eq!(ready.encode().unwrap(), expected);

    let offer = Payload::Offer {
        ingress: bee_wire::control::IngressMode::TrustedLab,
        path: [1; 16],
        index: 4,
        label: 100,
        downstream: [0; 32],
        downstream_label: 0,
        generation: 7,
        action: 1,
        lease: 60,
        capacity: None,
    };
    let mut expected = vec![1u8; 16];
    expected.extend([4, 0, 100]);
    expected.extend([0u8; 34]);
    expected.extend([0, 0, 0, 7, 1, 0, 0x3c, 0, 21, 0x80, 3, 0, 17, 1]);
    expected.extend([0; 16]);
    assert_eq!(offer.encode().unwrap(), expected);
    let mut bytes = offer.encode().unwrap();
    // Deliver must not name a next hop, Forward must.
    bytes[57] = 2;
    assert_eq!(
        Payload::decode(0x07, &bytes),
        Err(ControlError::Invalid("forward offer must name a next hop"))
    );
    bytes[19] = 2;
    bytes[57] = 1;
    assert_eq!(
        Payload::decode(0x07, &bytes),
        Err(ControlError::Invalid(
            "deliver offer must not name a next hop"
        ))
    );

    assert_eq!(
        Payload::Commit {
            path: [1; 16],
            generation: 7
        }
        .encode()
        .unwrap()
        .len(),
        22
    );
    assert_eq!(
        Payload::Error {
            id: [1; 16],
            path: [0; 16],
            reason: 5
        }
        .encode()
        .unwrap()
        .len(),
        36
    );
    assert_eq!(
        Payload::NodeAnnounce {
            noise_static: [0; 32],
            features: 0,
            relay: false,
            ttl: 0
        }
        .encode()
        .unwrap()
        .len(),
        47
    );
    assert_eq!(
        Payload::LinkAnnounce {
            neighbor: [0; 32],
            link: [0; 16],
            status: 2,
            transport: 1,
            rtt: 0,
            loss: 0,
            cost: 0,
            ttl: 0
        }
        .encode()
        .unwrap()
        .len(),
        66
    );
    assert_eq!(
        Payload::ServiceAnnounce {
            service: [0; 16],
            instance: [0; 16],
            protocol: 2,
            port: 1,
            flags: 0,
            ttl: 0
        }
        .encode()
        .unwrap()
        .len(),
        43
    );
    assert_eq!(
        Payload::SessionReady {
            id: [0; 16],
            epoch: [0; 16],
            hash: [0; 32],
            data_version: 1,
            control_version: 1,
            fragmentation: false,
        }
        .encode()
        .unwrap()
        .len(),
        68
    );
    assert_eq!(
        Payload::Signal {
            ticket: None,
            mode: bee_wire::control::SessionMode::EndToEnd,
            id: [0; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![0; 32]
        }
        .encode()
        .unwrap()
        .len(),
        74
    );
    assert_eq!(
        Payload::Probe {
            id: [0; 16],
            path: [0; 16],
            challenge: [0; 16],
            candidate: 0,
            mtu_blocked: false,
        }
        .encode()
        .unwrap()
        .len(),
        54
    );
    assert_eq!(
        Payload::ProbeAck {
            id: [0; 16],
            path: [0; 16],
            challenge: [0; 16],
            candidate: 0,
            family: 4,
            port: 1,
            ip: [0; 16]
        }
        .encode()
        .unwrap()
        .len(),
        73
    );
    assert_eq!(
        Payload::Refresh {
            path: [1; 16],
            generation: 1,
            lease: 5
        }
        .encode()
        .unwrap()
        .len(),
        24
    );
    assert_eq!(
        Payload::Release {
            path: [1; 16],
            generation: 1
        }
        .encode()
        .unwrap()
        .len(),
        22
    );
    assert_eq!(
        Payload::Abort {
            path: [1; 16],
            generation: 1,
            reason: 1
        }
        .encode()
        .unwrap()
        .len(),
        24
    );

    // One 27-byte record: id, family, transport, kind, priority, port, ip.
    let record = Payload::Candidate {
        batch: 1,
        entries: vec![Candidate {
            id: 0x0102_0304,
            family: 4,
            transport: 2,
            kind: 3,
            priority: 0x0506,
            port: 0x0708,
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4],
        }],
    }
    .encode()
    .unwrap();
    let mut expected = vec![0u8, 0, 0, 0, 0, 0, 0, 1, 1];
    expected.extend([1, 2, 3, 4, 4, 2, 3, 5, 6, 7, 8]);
    expected.extend([0u8; 12]);
    expected.extend([1, 2, 3, 4]);
    expected.extend([0, 0]);
    assert_eq!(record.len(), 38);
    assert_eq!(record, expected);
}

#[test]
fn request_generation_is_last_fixed_field() {
    let r = request();
    let b = Payload::Request(r.clone()).encode().unwrap();
    assert_eq!(b.len(), 107 + 32 * r.hops.len());
    assert_eq!(&b[b.len() - 2..], &[0u8, 0], "empty extension block");
    assert_eq!(&b[b.len() - 6..b.len() - 2], &7u32.to_be_bytes());
    assert_eq!(
        &b[b.len() - 8..b.len() - 6],
        &[0u8, 0],
        "policy hint stays zero"
    );
    assert_eq!(&b[b.len() - 10..b.len() - 8], &60u16.to_be_bytes());
    // Field order: path, epoch, source, target, count, hops, lease, policy, generation.
    assert_eq!(&b[..16], &[1u8; 16]);
    assert_eq!(&b[16..32], &[2u8; 16]);
    assert_eq!(&b[32..34], &[3u8; 32][..2]);
    assert_eq!(&b[64..66], &[4u8; 32][..2]);
    assert_eq!(b[96], 3);
    assert_eq!(&b[97..129], &[3u8; 32]);
    let mut bad = b.clone();
    bad[b.len() - 8] = 1;
    let Payload::Request(nonzero) = Payload::decode(0x06, &bad).unwrap() else {
        panic!("request");
    };
    assert_eq!(nonzero.policy_hint, 256);
    assert_eq!(Payload::Request(nonzero).encode().unwrap(), bad);
}

#[test]
fn ready_requires_nonzero_request_id_tlv() {
    let ready = Payload::Ready {
        path: [1; 16],
        generation: 7,
        lease: 60,
        request_id: [6; 16],
    };
    let b = ready.encode().unwrap();
    assert_eq!(b.len(), 44);
    // An unknown optional extension can precede the required critical one.
    let mut mixed = b[..22].to_vec();
    mixed.extend(24u16.to_be_bytes());
    mixed.extend([0, 1, 0, 0]);
    mixed.extend(&b[24..]);
    assert_eq!(Payload::decode(0x09, &mixed).unwrap(), ready);
    // Missing: TLV dropped, ExtensionsLen=0.
    let mut missing = b[..22].to_vec();
    missing.extend([0, 0]);
    assert_eq!(
        Payload::decode(0x09, &missing),
        Err(ControlError::Extensions("missing request id tlv"))
    );
    // Nil request id.
    let mut nil = b.clone();
    nil[28..].fill(0);
    assert_eq!(
        Payload::decode(0x09, &nil),
        Err(ControlError::Extensions("nil request id"))
    );
    // Wrong length.
    let mut short = b[..b.len() - 1].to_vec();
    short[26..28].copy_from_slice(&15u16.to_be_bytes());
    short[22..24].copy_from_slice(&19u16.to_be_bytes());
    assert!(Payload::decode(0x09, &short).is_err());
    // Duplicate and out-of-order.
    let mut dup = b.clone();
    dup.extend(&b[24..]);
    dup[22..24].copy_from_slice(&40u16.to_be_bytes());
    assert_eq!(
        Payload::decode(0x09, &dup),
        Err(ControlError::Extensions("tlv type not ascending"))
    );
    // The critical request-id TLV is exclusive to PATH_READY.
    let mut ack = Payload::Ack {
        id: [1; 16],
        stage: 1,
    }
    .encode()
    .unwrap();
    ack[17..19].copy_from_slice(&20u16.to_be_bytes());
    ack.extend(&b[24..]);
    assert_eq!(
        Payload::decode(0x0f, &ack),
        Err(ControlError::Extensions(
            "request id tlv only allowed on path ready"
        ))
    );
}

#[test]
fn unknown_tlv_handling() {
    let ack = Payload::Ack {
        id: [1; 16],
        stage: 1,
    };
    let mut bytes = ack.encode().unwrap();
    // Unknown non-critical TLVs are skipped and dropped on re-encode.
    bytes[17..19].copy_from_slice(&10u16.to_be_bytes());
    bytes.extend([0x00, 0x07, 0x00, 0x02, 0xde, 0xad]);
    bytes.extend([0x00, 0x08, 0x00, 0x00]);
    let decoded = Payload::decode(0x0f, &bytes).unwrap();
    assert_eq!(decoded, ack);
    assert_eq!(decoded.encode().unwrap(), ack.encode().unwrap());
    // Unknown critical TLV rejects the whole message.
    let mut critical = ack.encode().unwrap();
    critical[17..19].copy_from_slice(&4u16.to_be_bytes());
    critical.extend([0x80, 0x02, 0x00, 0x00]);
    assert_eq!(
        Payload::decode(0x0f, &critical),
        Err(ControlError::Extensions("unknown critical tlv"))
    );
}

#[test]
fn extension_bounds() {
    let ack = Payload::Ack {
        id: [1; 16],
        stage: 1,
    };
    let base = ack.encode().unwrap();
    let with = |ext: &[u8]| {
        let mut bytes = base.clone();
        bytes[17..19].copy_from_slice(&(ext.len() as u16).to_be_bytes());
        bytes.extend(ext);
        bytes
    };
    // 33 TLVs exceed the per-message count.
    let mut many = Vec::new();
    for i in 0..33u16 {
        many.extend((0x200 + i * 2).to_be_bytes());
        many.extend([0, 0]);
    }
    assert_eq!(
        Payload::decode(0x0f, &with(&many)),
        Err(ControlError::Extensions("too many tlvs"))
    );
    // 32 are fine.
    assert!(Payload::decode(0x0f, &with(&many[..128])).is_ok());
    let mut exact = vec![0, 9, 3, 0xfc];
    exact.extend([0; 1020]);
    assert_eq!(exact.len(), 1024);
    assert_eq!(Payload::decode(0x0f, &with(&exact)).unwrap(), ack);
    // A single 1021-byte value blows the 1024-byte block budget.
    let mut huge = vec![0x00, 0x09, 0x03, 0xfd];
    huge.extend(vec![0; 1021]);
    assert_eq!(
        Payload::decode(0x0f, &with(&huge)),
        Err(ControlError::Extensions("extension block too large"))
    );
    // Declared value length past the block end.
    assert_eq!(
        Payload::decode(0x0f, &with(&[0x00, 0x09, 0x00, 0x10, 1, 2])),
        Err(ControlError::Extensions("tlv value overrun"))
    );
    assert_eq!(
        Payload::decode(0x0f, &with(&[0x00, 0x09, 0x00])),
        Err(ControlError::Extensions("truncated tlv header"))
    );
}

#[test]
fn candidate_bounds() {
    let one = Payload::Candidate {
        batch: 1,
        entries: vec![candidate(1)],
    };
    let bytes = one.encode().unwrap();
    assert_eq!(bytes.len(), 2 + 8 + 1 + 27);
    assert_eq!(Payload::decode(0x03, &bytes), Ok(one));

    let sixteen = Payload::Candidate {
        batch: 1,
        entries: (1..=16).map(candidate).collect(),
    };
    let bytes = sixteen.encode().unwrap();
    assert_eq!(Payload::decode(0x03, &bytes), Ok(sixteen));

    // IDs are unique and nonzero, but they need not be sorted.
    let unsorted = Payload::Candidate {
        batch: 1,
        entries: vec![candidate(3), candidate(1), candidate(2)],
    };
    let bytes = unsorted.encode().unwrap();
    assert_eq!(Payload::decode(0x03, &bytes), Ok(unsorted));

    for bad in [
        Payload::Candidate {
            batch: 1,
            entries: vec![],
        },
        Payload::Candidate {
            batch: 1,
            entries: (1..=17).map(candidate).collect(),
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![candidate(1), candidate(1)],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                id: 0,
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                family: 5,
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                transport: 3,
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                kind: 4,
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                port: 0,
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                ip: [1; 16],
                ..candidate(1)
            }],
        },
        Payload::Candidate {
            batch: 1,
            entries: vec![Candidate {
                family: 6,
                ip: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ..candidate(1)
            }],
        },
    ] {
        assert!(bad.encode().is_err(), "{bad:?}");
    }
    // Count byte outside 1..=16 is rejected before reading any record.
    let mut bytes = Payload::Candidate {
        batch: 1,
        entries: vec![candidate(1)],
    }
    .encode()
    .unwrap();
    bytes[8] = 0;
    assert_eq!(
        Payload::decode(0x03, &bytes),
        Err(ControlError::Invalid("candidate count"))
    );
    bytes[8] = 17;
    assert!(Payload::decode(0x03, &bytes).is_err());
}

#[test]
fn request_semantics() {
    let ok = request();
    assert!(ok.validate().is_ok());
    let cases = vec![
        Request {
            path: [0; 16],
            ..request()
        },
        Request {
            generation: 0,
            ..request()
        },
        Request {
            hops: vec![[3; 32]],
            ..request()
        },
        Request {
            hops: vec![
                [3; 32], [5; 32], [6; 32], [7; 32], [8; 32], [9; 32], [10; 32], [11; 32], [4; 32],
            ],
            ..request()
        },
        Request {
            hops: vec![[3; 32], [3; 32], [4; 32]],
            ..request()
        },
        Request {
            hops: vec![[3; 32], [0; 32], [4; 32]],
            ..request()
        },
        Request {
            source: [9; 32],
            ..request()
        },
        Request {
            target: [9; 32],
            ..request()
        },
    ];
    for bad in cases {
        assert!(bad.validate().is_err(), "{bad:?}");
        assert!(Payload::Request(bad).encode().is_err());
    }
    let mut max = request();
    max.hops = vec![
        [3; 32], [5; 32], [6; 32], [7; 32], [8; 32], [9; 32], [10; 32], [4; 32],
    ];
    assert!(max.validate().is_ok());
    for lease in [4, 601] {
        assert!(
            Payload::Request(Request { lease, ..request() })
                .encode()
                .is_err()
        );
    }
    for lease in [5, 600] {
        let p = Payload::Request(Request { lease, ..request() });
        let bytes = p.encode().unwrap();
        assert_eq!(Payload::decode(0x06, &bytes), Ok(p));
    }
}

#[test]
fn field_semantics() {
    let signal = |step: u8, cookie: [u8; 16], noise: Vec<u8>| Payload::Signal {
        ticket: None,
        mode: bee_wire::control::SessionMode::EndToEnd,
        id: [1; 16],
        step,
        cookie,
        noise,
    };
    for bad in [
        signal(0, [0; 16], vec![1]),
        signal(4, [0; 16], vec![1]),
        signal(2, [1; 16], vec![1]),
        signal(3, [1; 16], vec![1]),
        signal(1, [0; 16], vec![]),
    ] {
        assert!(bad.encode().is_err(), "{bad:?}");
    }
    for step in 1..=3 {
        let p = signal(step, [0; 16], vec![1, 2, 3]);
        let bytes = p.encode().unwrap();
        assert_eq!(Payload::decode(0x01, &bytes), Ok(p));
    }
    assert!(signal(1, [9; 16], vec![1]).encode().is_ok());

    for version in [0, 2] {
        assert!(
            Payload::SessionReady {
                id: [1; 16],
                epoch: [1; 16],
                hash: [1; 32],
                data_version: version,
                control_version: 1,
                fragmentation: false,
            }
            .encode()
            .is_err()
        );
        assert!(
            Payload::SessionReady {
                id: [1; 16],
                epoch: [1; 16],
                hash: [1; 32],
                data_version: 1,
                control_version: version,
                fragmentation: false,
            }
            .encode()
            .is_err()
        );
    }

    // NilPath is legal for probe, probe ack and error only.
    for path in [[0; 16], [1; 16]] {
        for p in [
            Payload::Probe {
                id: [1; 16],
                path,
                challenge: [1; 16],
                candidate: 1,
                mtu_blocked: false,
            },
            Payload::ProbeAck {
                id: [1; 16],
                path,
                challenge: [1; 16],
                candidate: 1,
                family: 4,
                port: 9,
                ip: [0; 16],
            },
            Payload::Error {
                id: [1; 16],
                path,
                reason: 1,
            },
        ] {
            let bytes = p.encode().unwrap();
            assert_eq!(Payload::decode(p.code(), &bytes), Ok(p));
        }
        let nil_ok = path == [0; 16];
        let commit = Payload::Commit {
            path,
            generation: 1,
        };
        assert_eq!(commit.encode().is_ok(), !nil_ok);
    }
    // Endpoint fields follow the same family rules as candidates.
    assert!(
        Payload::ProbeAck {
            id: [1; 16],
            path: [0; 16],
            challenge: [1; 16],
            candidate: 0,
            family: 4,
            port: 1,
            ip: [1; 16],
        }
        .encode()
        .is_err()
    );

    for reason in [0, 6] {
        assert!(
            Payload::Abort {
                path: [1; 16],
                generation: 1,
                reason,
            }
            .encode()
            .is_err()
        );
    }
    for stage in [3, 0xff] {
        assert!(Payload::Ack { id: [1; 16], stage }.encode().is_err());
    }
    assert!(
        Payload::Error {
            id: [1; 16],
            path: [1; 16],
            reason: 0,
        }
        .encode()
        .is_err()
    );
    for index in [0, 8] {
        assert!(
            Payload::Offer {
                ingress: bee_wire::control::IngressMode::TrustedLab,
                path: [1; 16],
                index,
                label: 1,
                downstream: [1; 32],
                downstream_label: 1,
                generation: 1,
                action: 2,
                lease: 60,
                capacity: None,
            }
            .encode()
            .is_err()
        );
    }
    for label in [0, 1] {
        let p = Payload::Offer {
            ingress: bee_wire::control::IngressMode::TrustedLab,
            path: [1; 16],
            index: 1,
            label,
            downstream: [1; 32],
            downstream_label: 1,
            generation: 1,
            action: 2,
            lease: 60,
            capacity: None,
        };
        assert_eq!(p.encode().is_ok(), label != 0);
    }
    for action in [0, 3] {
        assert!(
            Payload::Offer {
                ingress: bee_wire::control::IngressMode::TrustedLab,
                path: [1; 16],
                index: 1,
                label: 1,
                downstream: [1; 32],
                downstream_label: 1,
                generation: 1,
                action,
                lease: 60,
                capacity: None,
            }
            .encode()
            .is_err()
        );
    }
    assert!(
        Payload::LinkAnnounce {
            neighbor: [1; 32],
            link: [1; 16],
            status: 3,
            transport: 1,
            rtt: 0,
            loss: 0,
            cost: 0,
            ttl: 0,
        }
        .encode()
        .is_err()
    );
    assert!(
        Payload::LinkAnnounce {
            neighbor: [1; 32],
            link: [1; 16],
            status: 1,
            transport: 3,
            rtt: 0,
            loss: 0,
            cost: 0,
            ttl: 0,
        }
        .encode()
        .is_err()
    );
    assert!(
        Payload::ServiceAnnounce {
            service: [1; 16],
            instance: [1; 16],
            protocol: 3,
            port: 1,
            flags: 0,
            ttl: 0,
        }
        .encode()
        .is_err()
    );
}

#[test]
fn helpers() {
    for p in samples() {
        assert_eq!(
            p.needs_ack(),
            !matches!(
                p,
                Payload::ServiceObject { .. }
                    | Payload::Autonomy { .. }
                    | Payload::Route { .. }
                    | Payload::Ack { .. }
                    | Payload::ProbeAck { .. }
                    | Payload::NodeAnnounce { .. }
                    | Payload::LinkAnnounce { .. }
                    | Payload::ServiceAnnounce { .. }
            )
        );
    }
    // Broadcast ANNOUNCE never asks for an ACK.
    assert!(
        !Payload::NodeAnnounce {
            noise_static: [1; 32],
            features: 0,
            relay: true,
            ttl: 1
        }
        .needs_ack()
    );
    assert!(
        !Payload::LinkAnnounce {
            neighbor: [1; 32],
            link: [1; 16],
            status: 1,
            transport: 1,
            rtt: 0,
            loss: 0,
            cost: 0,
            ttl: 1
        }
        .needs_ack()
    );
    assert!(
        !Payload::ServiceAnnounce {
            service: [1; 16],
            instance: [1; 16],
            protocol: 1,
            port: 1,
            flags: 0,
            ttl: 1
        }
        .needs_ack()
    );
    assert!(
        Payload::Commit {
            path: [1; 16],
            generation: 1
        }
        .needs_ack()
    );
    assert_eq!(Payload::Request(request()).path(), Some(([1u8; 16], 7u32)));
    assert_eq!(
        Payload::Commit {
            path: [1; 16],
            generation: 2
        }
        .path(),
        Some(([1u8; 16], 2u32))
    );
    assert_eq!(
        Payload::Signal {
            ticket: None,
            mode: bee_wire::control::SessionMode::EndToEnd,
            id: [1; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![1]
        }
        .path(),
        None
    );
    assert_eq!(
        Payload::Error {
            id: [1; 16],
            path: [1; 16],
            reason: 1
        }
        .path(),
        None
    );
}

#[test]
fn oversized_payload_rejected() {
    // SIGNAL fixed part plus mode extension is 42 bytes, so 65282 noise bytes is the exact max.
    let max = Payload::Signal {
        ticket: None,
        mode: bee_wire::control::SessionMode::EndToEnd,
        id: [1; 16],
        step: 1,
        cookie: [0; 16],
        noise: vec![0; TCP_PAYLOAD_MAX - 42],
    };
    let bytes = max.encode().unwrap();
    assert_eq!(bytes.len(), TCP_PAYLOAD_MAX);
    assert_eq!(Payload::decode(0x01, &bytes), Ok(max));
    let too_much = Payload::Signal {
        ticket: None,
        mode: bee_wire::control::SessionMode::EndToEnd,
        id: [1; 16],
        step: 1,
        cookie: [0; 16],
        noise: vec![0; TCP_PAYLOAD_MAX - 41],
    };
    assert_eq!(too_much.encode(), Err(ControlError::TooLong));
    assert_eq!(
        Payload::decode(0x01, &vec![0; TCP_PAYLOAD_MAX + 1]),
        Err(ControlError::TooLong)
    );
    assert!(std::error::Error::source(&ControlError::Truncated).is_none());
    assert_eq!(
        ControlError::Truncated.to_string(),
        "control payload truncated"
    );
    assert_eq!(
        ControlError::UnknownCode(0x42).to_string(),
        "unknown control message code 0x42"
    );
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        code in 0u8..=0x16,
        bytes in proptest::collection::vec(any::<u8>(), 0..400)
    ) {
        if let Ok(payload) = Payload::decode(code, &bytes) {
            let encoded = payload.encode().expect("decoded payload must re-encode");
            prop_assert_eq!(Payload::decode(code, &encoded).unwrap(), payload);
        }
    }
}

#[test]
fn authenticated_context_extensions_are_required_and_strict() {
    for mode in [SessionMode::EndToEnd, SessionMode::NeighborAuth] {
        let payload = Payload::Signal {
            ticket: None,
            mode,
            id: [1; 16],
            step: 1,
            cookie: [0; 16],
            noise: vec![2; 32],
        };
        let bytes = payload.encode().unwrap();
        let offset = bytes.len() - 7;
        let mut missing = bytes[..offset].to_vec();
        missing.extend([0, 0]);
        assert!(Payload::decode(1, &missing).is_err());
        for value in [0, 3, 255] {
            let mut bad = bytes.clone();
            *bad.last_mut().unwrap() = value;
            assert!(Payload::decode(1, &bad).is_err());
        }
        assert_eq!(Payload::decode(1, &bytes).unwrap(), payload);
    }
    for ingress in [
        IngressMode::TrustedLab,
        IngressMode::HopAuth { epoch: [9; 16] },
    ] {
        let payload = Payload::Offer {
            ingress,
            path: [1; 16],
            index: 1,
            label: 42,
            downstream: [0; 32],
            downstream_label: 0,
            generation: 1,
            action: 1,
            lease: 60,
            capacity: None,
        };
        let bytes = payload.encode().unwrap();
        let offset = bytes.len() - 23;
        let mut missing = bytes[..offset].to_vec();
        missing.extend([0, 0]);
        assert!(Payload::decode(7, &missing).is_err());
        assert_eq!(Payload::decode(7, &bytes).unwrap(), payload);
        let mut unknown = bytes.clone();
        unknown[offset + 6] = 3;
        assert!(Payload::decode(7, &unknown).is_err());
        let mut duplicate = bytes.clone();
        duplicate[offset..offset + 2].copy_from_slice(&42u16.to_be_bytes());
        duplicate.extend(&bytes[offset + 2..]);
        assert!(Payload::decode(7, &duplicate).is_err());
        if ingress == IngressMode::TrustedLab {
            let mut bad = bytes.clone();
            *bad.last_mut().unwrap() = 1;
            assert!(Payload::decode(7, &bad).is_err());
        }
    }
}

#[test]
fn capability_and_budget_tlvs_are_signed_payload_facts_not_fixed_fields() {
    let ready = Payload::SessionReady {
        id: [1; 16],
        epoch: [2; 16],
        hash: [3; 32],
        data_version: 1,
        control_version: 1,
        fragmentation: true,
    };
    let bytes = ready.encode().unwrap();
    assert_eq!(&bytes[66..], &[0, 9, 0x80, 4, 0, 5, 1, 0xff, 0xff, 5, 0xc0]);
    assert_eq!(Payload::decode(2, &bytes).unwrap(), ready);
    let mut r = request();
    r.frame_budget = bee_wire::DATA_FRAME_MAX as u16;
    let p = Payload::Request(r.clone());
    let bytes = p.encode().unwrap();
    let mut expected = vec![0, 6, 0x80, 5, 0, 2];
    expected.extend((bee_wire::DATA_FRAME_MAX as u16).to_be_bytes());
    assert_eq!(&bytes[bytes.len() - expected.len()..], expected);
    assert_eq!(Payload::decode(6, &bytes).unwrap(), p);
    for budget in [
        0,
        (bee_wire::DATA_FRAME_MIN - 1) as u16,
        (bee_wire::DATA_FRAME_MAX + 1) as u16,
        u16::MAX,
    ] {
        r.frame_budget = budget;
        assert!(Payload::Request(r.clone()).encode().is_err());
        let mut bad = bytes.clone();
        let end = bad.len();
        bad[end - 2..].copy_from_slice(&budget.to_be_bytes());
        assert!(Payload::decode(6, &bad).is_err());
    }
    let mut invalid = ready.encode().unwrap();
    *invalid.last_mut().unwrap() ^= 1;
    assert!(Payload::decode(2, &invalid).is_err());
}

#[test]
fn tlvs_reject_duplicate_wrong_placement_and_truncated_capability() {
    let ready = Payload::SessionReady {
        id: [1; 16],
        epoch: [2; 16],
        hash: [3; 32],
        data_version: 1,
        control_version: 1,
        fragmentation: true,
    };
    let mut bytes = ready.encode().unwrap();
    let tlv = bytes[68..].to_vec();
    bytes.extend(&tlv);
    bytes[66..68].copy_from_slice(&18u16.to_be_bytes());
    assert!(Payload::decode(2, &bytes).is_err());
    let mut short = ready.encode().unwrap();
    short.pop();
    short[66..68].copy_from_slice(&8u16.to_be_bytes());
    short[70..72].copy_from_slice(&4u16.to_be_bytes());
    assert!(Payload::decode(2, &short).is_err());
    let mut wrong = Payload::Commit {
        path: [1; 16],
        generation: 1,
    }
    .encode()
    .unwrap();
    let end = wrong.len();
    wrong[end - 2..].copy_from_slice(&(tlv.len() as u16).to_be_bytes());
    wrong.extend(tlv);
    assert!(Payload::decode(8, &wrong).is_err());
    let mut request = request();
    request.frame_budget = bee_wire::DATA_FRAME_MAX as u16;
    let mut bytes = Payload::Request(request).encode().unwrap();
    let end = bytes.len();
    let tlv = bytes[end - 6..].to_vec();
    bytes[end - 8..end - 6].copy_from_slice(&12u16.to_be_bytes());
    bytes.extend(tlv);
    assert!(Payload::decode(6, &bytes).is_err());
}

#[test]
fn record_carrier_is_bounded_unicast_and_never_requests_an_ack_storm() {
    let p = Payload::Autonomy {
        record: b"TOPO".to_vec(),
    };
    assert_eq!(p.code(), 0x12);
    assert!(!p.needs_ack());
    assert!(p.path().is_none());
    assert_eq!(p.encode().unwrap(), b"\0\x04TOPO\0\0");
    assert_eq!(Payload::decode(0x12, &p.encode().unwrap()).unwrap(), p);
    assert!(Payload::Autonomy { record: Vec::new() }.encode().is_err());
    assert!(
        Payload::Autonomy {
            record: vec![0; 801]
        }
        .encode()
        .is_err()
    );
    let max = Payload::Autonomy {
        record: vec![0; 800],
    };
    assert_eq!(max.encode().unwrap().len(), 804);
    for bytes in [
        vec![0, 0, 0, 0],
        vec![3, 33],
        vec![0, 1, 0],
        vec![0, 1, 0, 0, 0, 9],
    ] {
        assert!(Payload::decode(0x12, &bytes).is_err());
    }
}

#[test]
fn membership_ticket_tlv_is_optional_bounded_and_neighbor_initial_only() {
    let payload = Payload::Signal {
        mode: SessionMode::NeighborAuth,
        id: [1; 16],
        step: 1,
        cookie: [0; 16],
        noise: vec![2; 32],
        ticket: Some(vec![0x55; MEMBERSHIP_TICKET_LEN]),
    };
    let bytes = payload.encode().unwrap();
    assert_eq!(bytes.len(), 241);
    assert_eq!(&bytes[67..76], &[0, 172, 0x80, 2, 0, 1, 2, 0x80, 6]);
    assert_eq!(Payload::decode(1, &bytes).unwrap(), payload);
    for length in [0, MEMBERSHIP_TICKET_LEN - 1, MEMBERSHIP_TICKET_LEN + 1] {
        let mut bad = payload.clone();
        if let Payload::Signal { ticket, .. } = &mut bad {
            *ticket = Some(vec![0; length]);
        }
        assert!(bad.encode().is_err());
    }
    for (mode, step) in [
        (SessionMode::EndToEnd, 1),
        (SessionMode::NeighborAuth, 2),
        (SessionMode::NeighborAuth, 3),
    ] {
        let mut bad = payload.clone();
        if let Payload::Signal {
            mode: m, step: s, ..
        } = &mut bad
        {
            *m = mode;
            *s = step;
        }
        assert!(bad.encode().is_err());
    }
    let mut duplicate = bytes.clone();
    duplicate.extend_from_slice(&bytes[74..]);
    duplicate[67..69].copy_from_slice(&391u16.to_be_bytes());
    assert!(Payload::decode(1, &duplicate).is_err());
    let mut short = bytes;
    short.pop();
    assert!(Payload::decode(1, &short).is_err());
}

#[test]
fn service_objects_are_bounded_opaque_bytes_not_member_admission() {
    let record = service_object(SERVICE_OBJECT_MAX);
    let p = Payload::ServiceObject {
        record: record.clone(),
        historical_ticket: None,
    };
    let bytes = p.encode().unwrap();
    assert_eq!(bytes.len(), record.len() + 4);
    assert_eq!(&bytes[..2], &(SERVICE_OBJECT_MAX as u16).to_be_bytes());
    assert_eq!(&bytes[2..2 + record.len()], record);
    assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
    assert_eq!(Payload::decode(0x13, &bytes).unwrap(), p);
    assert!(!p.needs_ack());
    // These are deliberately not valid signatures: this layer cannot authorize them.
    for size in [0, SERVICE_OBJECT_MIN - 1, SERVICE_OBJECT_MAX + 1] {
        let mut raw = vec![0; size];
        if size >= 4 {
            raw[..4].copy_from_slice(b"SERV");
        }
        assert!(
            Payload::ServiceObject {
                record: raw,
                historical_ticket: None
            }
            .encode()
            .is_err()
        );
    }
    let mut wrong = service_object(SERVICE_OBJECT_MIN);
    wrong[0] ^= 1;
    assert!(
        Payload::ServiceObject {
            record: wrong,
            historical_ticket: None
        }
        .encode()
        .is_err()
    );
    let mut too_big = bytes.clone();
    too_big.resize(SERVICE_PAYLOAD_MAX + 1, 0);
    assert!(Payload::decode(0x13, &too_big).is_err());
}

#[test]
fn historical_proof_is_policy_only_and_never_a_signal_ticket() {
    let mut ticket = vec![0; MEMBERSHIP_TICKET_LEN];
    ticket[..4].copy_from_slice(b"TCKT");
    let p = Payload::ServiceObject {
        record: service_object(741),
        historical_ticket: Some(ticket.clone()),
    };
    let bytes = p.encode().unwrap();
    assert_eq!(bytes.len(), 912);
    assert_eq!(Payload::decode(0x13, &bytes).unwrap(), p);
    let mut wrong_kind = bytes.clone();
    wrong_kind[6] = 2;
    assert!(Payload::decode(0x13, &wrong_kind).is_err());
    let mut wrong_magic = bytes.clone();
    wrong_magic[749] ^= 1;
    assert!(Payload::decode(0x13, &wrong_magic).is_err());
    for n in 0..bytes.len() {
        assert!(Payload::decode(0x13, &bytes[..n]).is_err());
    }
    let mut duplicate = bytes.clone();
    let ext = duplicate[743..745].to_vec();
    assert_eq!(ext, 167u16.to_be_bytes());
    duplicate[743..745].copy_from_slice(&334u16.to_be_bytes());
    duplicate.extend_from_slice(&bytes[745..]);
    assert!(Payload::decode(0x13, &duplicate).is_err());
    let mut non_policy = service_object(SERVICE_OBJECT_MIN);
    non_policy[4] = 2;
    assert!(
        Payload::ServiceObject {
            record: non_policy,
            historical_ticket: Some(ticket.clone())
        }
        .encode()
        .is_err()
    );
    assert!(
        Payload::ServiceObject {
            record: service_object(SERVICE_OBJECT_MAX + 1),
            historical_ticket: Some(ticket.clone())
        }
        .encode()
        .is_err()
    );
    // A historical-ticket TLV costs an 8-byte prefix and header plus its 163-byte
    // value; the record cap binds before the payload budget does.
    let max_with_proof = Payload::ServiceObject {
        record: service_object(SERVICE_OBJECT_MAX),
        historical_ticket: Some(ticket.clone()),
    };
    let bytes = max_with_proof.encode().unwrap();
    assert_eq!(bytes.len(), SERVICE_OBJECT_MAX + 8 + MEMBERSHIP_TICKET_LEN);
    assert_eq!(Payload::decode(0x13, &bytes).unwrap(), max_with_proof);
    assert!(
        Payload::ServiceObject {
            record: service_object(SERVICE_OBJECT_MAX + 1),
            historical_ticket: Some(ticket.clone())
        }
        .encode()
        .is_err()
    );
    for n in [MEMBERSHIP_TICKET_LEN - 1, MEMBERSHIP_TICKET_LEN + 1] {
        assert!(
            Payload::ServiceObject {
                record: service_object(176),
                historical_ticket: Some(vec![0; n])
            }
            .encode()
            .is_err()
        );
    }
    let mut ack = Payload::Ack {
        id: [1; 16],
        stage: 0,
    }
    .encode()
    .unwrap();
    ack[17..19].copy_from_slice(&167u16.to_be_bytes());
    ack.extend(HISTORICAL_MEMBERSHIP_TLV.to_be_bytes());
    ack.extend(163u16.to_be_bytes());
    ack.extend(ticket);
    assert!(Payload::decode(0x0f, &ack).is_err());
}

#[test]
fn route_records_are_unicast_bounded_and_carry_no_ack() {
    let payload = Payload::Route {
        record: b"ROUTadvert".to_vec(),
    };
    assert_eq!(payload.code(), 0x16);
    assert_eq!(payload.encode().unwrap(), b"\0\x0aROUTadvert\0\0");
    assert_eq!(
        Payload::decode(0x16, &payload.encode().unwrap()),
        Ok(payload.clone())
    );
    assert!(
        !Payload::Route {
            record: vec![0xa5; 16],
        }
        .needs_ack()
    );
    assert_eq!(
        Payload::Route {
            record: vec![0xa5; 16],
        }
        .path(),
        None
    );

    // 0 and 1601 bytes are outside the record budget; 1 and 1600 are the edges.
    for (len, ok) in [
        (0, false),
        (1, true),
        (1599, true),
        (1600, true),
        (1601, false),
    ] {
        let payload = Payload::Route {
            record: vec![0xa5; len],
        };
        let encoded = payload.encode();
        assert_eq!(encoded.is_ok(), ok, "record length {len}");
        let mut wire = (len as u16).to_be_bytes().to_vec();
        wire.extend(vec![0xa5; len]);
        wire.extend([0, 0]);
        assert_eq!(
            Payload::decode(0x16, &wire).is_ok(),
            ok,
            "wire length {len}"
        );
        if let Ok(bytes) = encoded {
            assert_eq!(bytes.len(), 4 + len);
            assert_eq!(Payload::decode(0x16, &bytes).unwrap(), payload);
        }
    }
    assert_eq!(
        Payload::Route {
            record: vec![0xa5; ROUTE_RECORD_MAX + 1],
        }
        .encode(),
        Err(ControlError::Invalid("route record length"))
    );

    // Route carries no required TLV: non-critical extensions are skipped and
    // dropped, while an unknown critical TLV still rejects the message.
    let base = payload.encode().unwrap();
    for n in 0..base.len() {
        assert!(Payload::decode(0x16, &base[..n]).is_err(), "prefix {n}");
    }
    let mut long = base.clone();
    long.push(0);
    assert_eq!(
        Payload::decode(0x16, &long),
        Err(ControlError::TrailingBytes)
    );
    let mut extended = base.clone();
    let end = extended.len();
    extended[end - 2..].copy_from_slice(&5u16.to_be_bytes());
    extended.extend([0x12, 0x34, 0, 1, 0xa5]);
    assert_eq!(Payload::decode(0x16, &extended).unwrap(), payload);
    let mut critical = base;
    let end = critical.len();
    critical[end - 2..].copy_from_slice(&4u16.to_be_bytes());
    critical.extend([0x92, 0x34, 0, 0]);
    assert_eq!(
        Payload::decode(0x16, &critical),
        Err(ControlError::Extensions("unknown critical tlv"))
    );
}

fn peering_payloads(noise_len: usize, grant_len: usize) -> [Payload; 2] {
    [
        Payload::PeeringSignal {
            instance: Box::new([1; PEERING_INSTANCE_LEN]),
            step: 1,
            cookie: [2; 16],
            noise: vec![3; noise_len],
            grant: vec![4; grant_len],
        },
        Payload::PeeringAdmit {
            instance: Box::new([1; PEERING_INSTANCE_LEN]),
            noise: vec![3; noise_len],
            grant: vec![4; grant_len],
        },
    ]
}

#[test]
fn peering_signal_and_admit_roundtrip() {
    for (noise, grant) in [(0, 0), (1, 1), (PEERING_NOISE_MAX, PEERING_GRANT_MAX)] {
        for payload in peering_payloads(noise, grant) {
            let bytes = payload.encode().unwrap();
            assert_eq!(Payload::decode(payload.code(), &bytes), Ok(payload.clone()));
            assert_eq!(
                Payload::decode_peering(payload.code(), &bytes),
                Ok(payload.clone())
            );
            for n in 0..bytes.len() {
                assert!(Payload::decode(payload.code(), &bytes[..n]).is_err());
            }
        }
    }
    let mut signal = peering_payloads(1, 1)[0].clone();
    if let Payload::PeeringSignal { step, .. } = &mut signal {
        *step = 0;
    }
    assert_eq!(
        Payload::decode(signal.code(), &signal.encode().unwrap()),
        Ok(signal)
    );
}

#[test]
fn peering_rejects_invalid_instance_lengths() {
    for payload in peering_payloads(1, 1) {
        for length in [0u16, 193, 195] {
            let mut bytes = payload.encode().unwrap();
            bytes[..2].copy_from_slice(&length.to_be_bytes());
            assert_eq!(
                Payload::decode(payload.code(), &bytes),
                Err(ControlError::Invalid("peering instance length"))
            );
        }
    }
}

#[test]
fn peering_rejects_oversized_noise_and_grant() {
    for (noise, grant, error) in [
        (PEERING_NOISE_MAX + 1, 1, "peering noise length"),
        (1, PEERING_GRANT_MAX + 1, "peering grant length"),
    ] {
        for payload in peering_payloads(noise, grant) {
            assert_eq!(payload.encode(), Err(ControlError::Invalid(error)));
        }
        for payload in peering_payloads(1, 1) {
            let mut bytes = payload.encode().unwrap();
            let noise_offset = if payload.code() == 0x18 {
                PEERING_INSTANCE_LEN + 19
            } else {
                PEERING_INSTANCE_LEN + 2
            };
            let offset = if noise > 1 {
                noise_offset
            } else {
                noise_offset + 3
            };
            let length = if noise > 1 { noise } else { grant };
            bytes[offset..offset + 2].copy_from_slice(&(length as u16).to_be_bytes());
            assert_eq!(
                Payload::decode(payload.code(), &bytes),
                Err(ControlError::Invalid(error))
            );
        }
    }
}

#[test]
fn peering_rejects_invalid_step() {
    for step in [2, 255] {
        let mut payload = peering_payloads(1, 1)[0].clone();
        if let Payload::PeeringSignal { step: value, .. } = &mut payload {
            *value = step;
        }
        assert_eq!(payload.encode(), Err(ControlError::Invalid("peering step")));
        let mut bytes = peering_payloads(1, 1)[0].encode().unwrap();
        bytes[PEERING_INSTANCE_LEN + 2] = step;
        assert_eq!(
            Payload::decode(0x18, &bytes),
            Err(ControlError::Invalid("peering step"))
        );
    }
}
