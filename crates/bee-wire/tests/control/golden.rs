use bee_wire::control::*;
use bee_wire::{DATA_FRAME_MAX, DATA_FRAME_MIN};

#[path = "golden_bytes.rs"]
mod bytes;

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

fn candidate(id: u32) -> Candidate {
    Candidate {
        id,
        family: 4,
        transport: 1,
        kind: 1,
        priority: 0x1234,
        port: id as u16,
        ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1],
    }
}

fn record(len: usize) -> Vec<u8> {
    let mut record = vec![0xa5; len];
    record[..5].copy_from_slice(b"SERV\x01");
    record
}

fn ticket() -> Vec<u8> {
    let mut ticket = vec![0x5a; MEMBERSHIP_TICKET_LEN];
    ticket[..4].copy_from_slice(b"TCKT");
    ticket
}

fn signal(noise_len: usize, ticket: Option<Vec<u8>>) -> Payload {
    Payload::Signal {
        mode: if ticket.is_some() {
            SessionMode::NeighborAuth
        } else {
            SessionMode::EndToEnd
        },
        id: [1; 16],
        step: 1,
        cookie: [2; 16],
        noise: vec![0xa5; noise_len],
        ticket,
    }
}

fn session_ready(fragmentation: bool) -> Payload {
    Payload::SessionReady {
        id: [1; 16],
        epoch: [2; 16],
        hash: [3; 32],
        data_version: 1,
        control_version: 1,
        fragmentation,
    }
}

fn punch(count: u32) -> Payload {
    Payload::Punch {
        id: [1; 16],
        generation: 0x0102_0304_0506_0708,
        announcement: 0x1112_1314_1516_1718,
        expires: 0x2122_2324_2526_2728,
        phase: 0,
        entries: (1..=count).map(candidate).collect(),
        drift_challenge: None,
    }
}

fn request(count: u8, frame_budget: u16) -> Payload {
    Payload::Request(Request {
        path: [1; 16],
        generation: 0x0102_0304,
        epoch: [2; 16],
        source: [3; 32],
        target: [count + 2; 32],
        hops: (3..=count + 2).map(|id| [id; 32]).collect(),
        lease: 5,
        policy_hint: 0x1234,
        frame_budget,
        family: 0,
    })
}

fn offer(ingress: IngressMode) -> Payload {
    Payload::Offer {
        ingress,
        path: [1; 16],
        index: 1,
        label: 0x1234,
        downstream: [0; 32],
        downstream_label: 0,
        generation: 0x0102_0304,
        action: 1,
        lease: 5,
        capacity: None,
    }
}

// Minimal means the shortest legal variable fields, not indistinguishable zero
// fields: asymmetric scalar bytes also pin endianness and field order.
fn minimal_samples() -> Vec<(&'static str, u8, Payload)> {
    vec![
        ("punch_one", 0x15, punch(1)),
        (
            "management_min",
            0x14,
            Payload::Management {
                message: vec![0xa5],
            },
        ),
        (
            "service_min",
            0x13,
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MIN),
                historical_ticket: None,
            },
        ),
        (
            "autonomy_min",
            0x12,
            Payload::Autonomy { record: vec![0xa5] },
        ),
        (
            "route_min",
            0x16,
            Payload::Route {
                record: b"ROUT".to_vec(),
            },
        ),
        ("signal_min", 0x01, signal(1, None)),
        ("session_ready_min", 0x02, session_ready(false)),
        (
            "candidate_one",
            0x03,
            Payload::Candidate {
                batch: 0x0102_0304_0506_0708,
                entries: vec![candidate(1)],
            },
        ),
        (
            "probe_min",
            0x04,
            Payload::Probe {
                id: [1; 16],
                path: [0; 16],
                challenge: [3; 16],
                candidate: 0x0102_0304,
                mtu_blocked: false,
            },
        ),
        (
            "probe_ack_min",
            0x05,
            Payload::ProbeAck {
                id: [1; 16],
                path: [0; 16],
                challenge: [3; 16],
                candidate: 0x0102_0304,
                family: 4,
                port: 1,
                ip: candidate(1).ip,
            },
        ),
        ("request_min", 0x06, request(2, DATA_FRAME_MIN as u16)),
        ("offer_min", 0x07, offer(IngressMode::TrustedLab)),
        (
            "commit_min",
            0x08,
            Payload::Commit {
                path: [1; 16],
                generation: 0x0102_0304,
            },
        ),
        (
            "ready_min",
            0x09,
            Payload::Ready {
                path: [1; 16],
                generation: 0x0102_0304,
                lease: 5,
                request_id: [3; 16],
            },
        ),
        (
            "abort_min",
            0x0a,
            Payload::Abort {
                path: [1; 16],
                generation: 0x0102_0304,
                reason: 1,
            },
        ),
        (
            "release_min",
            0x0b,
            Payload::Release {
                path: [1; 16],
                generation: 0x0102_0304,
            },
        ),
        (
            "refresh_min",
            0x0c,
            Payload::Refresh {
                path: [1; 16],
                generation: 0x0102_0304,
                lease: 5,
            },
        ),
        (
            "ack_min",
            0x0f,
            Payload::Ack {
                id: [1; 16],
                stage: 0,
            },
        ),
        (
            "error_min",
            0x11,
            Payload::Error {
                id: [1; 16],
                path: [0; 16],
                reason: 1,
            },
        ),
        (
            "node_announce_min",
            0x0d,
            Payload::NodeAnnounce {
                noise_static: [1; 32],
                features: 0x0102_0304_0506_0708,
                relay: false,
                ttl: 0x1112_1314,
            },
        ),
        (
            "link_announce_min",
            0x0e,
            Payload::LinkAnnounce {
                neighbor: [1; 32],
                link: [2; 16],
                status: 1,
                transport: 1,
                rtt: 0x0102_0304,
                loss: 0x1112_1314,
                cost: 0x2122_2324,
                ttl: 0x3132,
            },
        ),
        (
            "service_announce_min",
            0x10,
            Payload::ServiceAnnounce {
                service: [1; 16],
                instance: [2; 16],
                protocol: 1,
                port: 1,
                flags: 0x1234,
                ttl: 0x0102_0304,
            },
        ),
    ]
}

fn boundary_samples() -> Vec<(&'static str, Payload)> {
    vec![
        ("punch_four", punch(4)),
        (
            "management_max",
            Payload::Management {
                message: vec![0xa5; MANAGEMENT_MESSAGE_MAX],
            },
        ),
        (
            "service_max",
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MAX),
                historical_ticket: None,
            },
        ),
        (
            "service_ticket_min",
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MIN),
                historical_ticket: Some(ticket()),
            },
        ),
        (
            "service_ticket_max",
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MAX),
                historical_ticket: Some(ticket()),
            },
        ),
        (
            "autonomy_max",
            Payload::Autonomy {
                record: vec![0xa5; AUTONOMY_RECORD_MAX],
            },
        ),
        ("signal_max", signal(TCP_PAYLOAD_MAX - 42, None)),
        ("signal_ticket", signal(1, Some(ticket()))),
        (
            "signal_ticket_max",
            signal(TCP_PAYLOAD_MAX - 46 - MEMBERSHIP_TICKET_LEN, Some(ticket())),
        ),
        ("session_ready_fragment", session_ready(true)),
        (
            "candidate_max",
            Payload::Candidate {
                batch: 0x0102_0304_0506_0708,
                entries: (1..=MAX_CANDIDATES as u32).map(candidate).collect(),
            },
        ),
        (
            "request_max",
            request(MAX_HOPS as u8, DATA_FRAME_MAX as u16),
        ),
        (
            "offer_hop_auth",
            offer(IngressMode::HopAuth { epoch: [2; 16] }),
        ),
    ]
}

fn field_at(payload: &Payload, mut offset: usize) -> &'static str {
    // Only used on failure: identify the changed wire field, including variable
    // sections, without dumping a 65 KiB noise message as diagnostic context.
    let fields = match payload {
        Payload::Multicast(_) => return "multicast payload",
        Payload::Punch { entries, .. } => vec![
            ("id", 16),
            ("generation", 8),
            ("announcement", 8),
            ("expires", 8),
            ("phase", 1),
            ("count", 1),
            ("entries", entries.len() * 27),
        ],
        Payload::Management { message } => vec![("message length", 2), ("message", message.len())],
        Payload::ServiceObject { record, .. }
        | Payload::Autonomy { record }
        | Payload::Route { record } => vec![("record length", 2), ("record", record.len())],
        Payload::PathMtuReport { .. } => vec![
            ("path", 16),
            ("generation", 4),
            ("capacity", 2),
            ("reference", 16),
        ],
        Payload::Signal { noise, .. } => vec![
            ("id", 16),
            ("step", 1),
            ("cookie", 16),
            ("noise length", 2),
            ("noise", noise.len()),
        ],
        Payload::PeeringSignal { noise, grant, .. } => vec![
            ("instance length", 2),
            ("instance", 194),
            ("step", 1),
            ("cookie", 16),
            ("noise length", 2),
            ("noise", noise.len()),
            ("grant length", 2),
            ("grant", grant.len()),
        ],
        Payload::PeeringAdmit { noise, grant, .. } => vec![
            ("instance length", 2),
            ("instance", 194),
            ("noise length", 2),
            ("noise", noise.len()),
            ("grant length", 2),
            ("grant", grant.len()),
        ],
        Payload::SessionReady { .. } | Payload::PeeringReady { .. } => vec![
            ("id", 16),
            ("epoch", 16),
            ("hash", 32),
            ("data_version", 1),
            ("control_version", 1),
        ],
        Payload::Candidate { entries, .. } => {
            vec![("batch", 8), ("count", 1), ("entries", entries.len() * 27)]
        }
        Payload::Probe { .. } => vec![
            ("id", 16),
            ("path", 16),
            ("challenge", 16),
            ("candidate", 4),
        ],
        Payload::ProbeAck { .. } => vec![
            ("id", 16),
            ("path", 16),
            ("challenge", 16),
            ("candidate", 4),
            ("family", 1),
            ("port", 2),
            ("ip", 16),
        ],
        Payload::Request(request) => vec![
            ("path", 16),
            ("epoch", 16),
            ("source", 32),
            ("target", 32),
            ("hop count", 1),
            ("hops", request.hops.len() * 32),
            ("lease", 2),
            ("policy_hint", 2),
            ("generation", 4),
        ],
        Payload::Offer { .. } => vec![
            ("path", 16),
            ("index", 1),
            ("label", 2),
            ("downstream", 32),
            ("downstream_label", 2),
            ("generation", 4),
            ("action", 1),
            ("lease", 2),
        ],
        Payload::Commit { .. } | Payload::Release { .. } => vec![("path", 16), ("generation", 4)],
        Payload::Ready { .. } | Payload::Refresh { .. } => {
            vec![("path", 16), ("generation", 4), ("lease", 2)]
        }
        Payload::Abort { .. } => vec![("path", 16), ("generation", 4), ("reason", 2)],
        Payload::Ack { .. } => vec![("id", 16), ("stage", 1)],
        Payload::Error { .. } => vec![("id", 16), ("path", 16), ("reason", 2)],
        Payload::NodeAnnounce { .. } => vec![
            ("noise_static", 32),
            ("features", 8),
            ("relay", 1),
            ("ttl", 4),
        ],
        Payload::LinkAnnounce { .. } => vec![
            ("neighbor", 32),
            ("link", 16),
            ("status", 1),
            ("transport", 1),
            ("rtt", 4),
            ("loss", 4),
            ("cost", 4),
            ("ttl", 2),
        ],
        Payload::ServiceAnnounce { .. } => vec![
            ("service", 16),
            ("instance", 16),
            ("protocol", 1),
            ("port", 2),
            ("flags", 2),
            ("ttl", 4),
        ],
    };
    for (field, len) in fields {
        if offset < len {
            return field;
        }
        offset -= len;
    }
    if offset < 2 {
        "ExtensionsLen"
    } else {
        "TLV extensions"
    }
}

fn assert_golden(name: &str, payload: &Payload, encoded: &[u8]) {
    let actual = hex(encoded);
    let expected = bytes::expected(name);
    let mismatch = || {
        let offset = actual
            .bytes()
            .zip(expected.bytes())
            .position(|(a, b)| a != b)
            .unwrap_or(actual.len().min(expected.len()))
            / 2;
        format!(
            "first differing byte {offset}, field {}",
            field_at(payload, offset)
        )
    };
    assert_eq!(
        actual,
        expected,
        "{name}, code {:#04x}, {}",
        payload.code(),
        mismatch()
    );
    assert_eq!(
        Payload::decode(payload.code(), encoded).unwrap(),
        *payload,
        "{name}: round-trip"
    );
}

#[test]
fn golden_minimal_payloads() {
    for (name, code, payload) in minimal_samples() {
        assert_eq!(payload.code(), code, "{name}: registry code");
        assert_golden(name, &payload, &payload.encode().unwrap());
    }
}

#[test]
fn golden_path_mtu_report() {
    let payload = Payload::PathMtuReport {
        path: [1; 16],
        generation: 0x0102_0304,
        capacity: 1400,
        reference: [2; 16],
    };
    let encoded = payload.encode().unwrap();
    assert_eq!(payload.code(), 0x17);
    assert_eq!(
        hex(&encoded),
        concat!(
            "01010101010101010101010101010101",
            "010203040578",
            "02020202020202020202020202020202",
            "0000"
        )
    );
    assert_eq!(Payload::decode(0x17, &encoded).unwrap(), payload);
}

#[test]
fn golden_boundary_payloads() {
    for (name, payload) in boundary_samples() {
        assert_golden(name, &payload, &payload.encode().unwrap());
    }
}

#[test]
fn golden_bench_extensions() {
    // No extensions is covered by session_ready_min. Here a non-critical Bench
    // extension stands alone, then precedes a critical Fragment extension.
    for (name, fragmentation) in [("bench_one", false), ("bench_multiple", true)] {
        let payload = session_ready(fragmentation);
        assert_golden(
            name,
            &payload,
            &payload.encode_session_ready_with_bench().unwrap(),
        );
    }
}

#[test]
fn golden_truncated_payloads() {
    for (name, _, payload) in minimal_samples() {
        let encoded = payload.encode().unwrap();
        assert_eq!(
            Payload::decode(payload.code(), &encoded[..encoded.len() - 1]),
            Err(ControlError::Truncated),
            "{name}: truncated last byte"
        );
    }
}

#[test]
fn golden_trailing_payloads() {
    // This pins the CURRENT behavior, not a proposed stricter policy: every
    // variant rejects a byte outside the declared extension block.
    for (name, _, payload) in minimal_samples() {
        let mut encoded = payload.encode().unwrap();
        encoded.push(0xa5);
        assert_eq!(
            Payload::decode(payload.code(), &encoded),
            Err(ControlError::TrailingBytes),
            "{name}: trailing byte"
        );
    }
}

#[test]
fn golden_empty_segments_are_rejected() {
    // Empty message/record/noise are NOT legal golden encodings in this codec.
    for (name, payload, expected) in [
        (
            "Management",
            Payload::Management { message: vec![] },
            ControlError::Invalid("management message length"),
        ),
        (
            "Autonomy",
            Payload::Autonomy { record: vec![] },
            ControlError::Invalid("autonomy record length"),
        ),
        (
            "ServiceObject",
            Payload::ServiceObject {
                record: vec![],
                historical_ticket: None,
            },
            ControlError::Invalid("service object length or magic"),
        ),
        (
            "Signal",
            signal(0, None),
            ControlError::Invalid("empty noise message"),
        ),
    ] {
        assert_eq!(payload.encode(), Err(expected), "{name}: empty encode");
    }
    for (code, expected) in [
        (0x14, "management message length"),
        (0x12, "autonomy record length"),
        (0x13, "service object length"),
    ] {
        assert_eq!(
            Payload::decode(code, &[0, 0, 0, 0]),
            Err(ControlError::Invalid(expected)),
            "code {code:#04x}: empty decode"
        );
    }
    let mut empty_signal = signal(1, None).encode().unwrap();
    empty_signal[33..35].copy_from_slice(&0u16.to_be_bytes());
    empty_signal.remove(35);
    assert_eq!(
        Payload::decode(0x01, &empty_signal),
        Err(ControlError::Invalid("empty noise message"))
    );
}

#[test]
fn golden_payload_budgets_are_enforced() {
    for (name, code, _) in minimal_samples() {
        let (limit, expected) = match code {
            0x14 => (
                MANAGEMENT_PAYLOAD_MAX,
                ControlError::Invalid("management payload budget"),
            ),
            0x13 => (
                SERVICE_PAYLOAD_MAX,
                ControlError::Invalid("service payload budget"),
            ),
            _ => (TCP_PAYLOAD_MAX, ControlError::TooLong),
        };
        assert_eq!(
            Payload::decode(code, &vec![0; limit + 1]),
            Err(expected),
            "{name}: payload budget + 1"
        );
    }
    for (name, payload) in [
        (
            "management_max",
            Payload::Management {
                message: vec![0xa5; MANAGEMENT_MESSAGE_MAX + 1],
            },
        ),
        (
            "service_max",
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MAX + 1),
                historical_ticket: None,
            },
        ),
        (
            "service_ticket_max",
            Payload::ServiceObject {
                record: record(SERVICE_OBJECT_MAX + 1),
                historical_ticket: Some(ticket()),
            },
        ),
        (
            "autonomy_max",
            Payload::Autonomy {
                record: vec![0xa5; AUTONOMY_RECORD_MAX + 1],
            },
        ),
        ("signal_max", signal(TCP_PAYLOAD_MAX - 41, None)),
        (
            "signal_ticket_max",
            signal(TCP_PAYLOAD_MAX - 45 - MEMBERSHIP_TICKET_LEN, Some(ticket())),
        ),
    ] {
        assert!(payload.encode().is_err(), "{name}: encode limit + 1");
        // Make a structurally complete over-limit wire message, not merely a
        // truncated body with an inflated length. Leave all TLVs intact.
        let mut valid = payload;
        let segment = match &mut valid {
            Payload::Management { message } => message,
            Payload::ServiceObject { record, .. } | Payload::Autonomy { record } => record,
            Payload::Signal { noise, .. } => noise,
            _ => unreachable!("only variable-length messages in this table"),
        };
        segment.pop();
        let mut encoded = valid.encode().unwrap();
        let length_offset = if matches!(valid, Payload::Signal { .. }) {
            33
        } else {
            0
        };
        let length = u16::from_be_bytes([encoded[length_offset], encoded[length_offset + 1]]);
        encoded[length_offset..length_offset + 2].copy_from_slice(&(length + 1).to_be_bytes());
        encoded.insert(length_offset + 2 + usize::from(length), 0xa5);
        assert!(
            Payload::decode(valid.code(), &encoded).is_err(),
            "{name}: decode limit + 1"
        );
    }
}

#[test]
fn golden_collection_limits_are_enforced() {
    for count in [0, 5] {
        assert!(punch(count).encode().is_err(), "Punch count {count}");
        let mut encoded = punch(1).encode().unwrap();
        encoded[41] = count as u8;
        assert_eq!(
            Payload::decode(0x15, &encoded),
            Err(ControlError::Invalid("punch candidate count"))
        );
    }
    for count in [0, MAX_CANDIDATES + 1] {
        let payload = Payload::Candidate {
            batch: 1,
            entries: (1..=count as u32).map(candidate).collect(),
        };
        assert!(payload.encode().is_err(), "Candidate count {count}");
        let mut encoded = minimal_samples()
            .into_iter()
            .find(|(_, code, _)| *code == 0x03)
            .unwrap()
            .2
            .encode()
            .unwrap();
        encoded[8] = count as u8;
        assert_eq!(
            Payload::decode(0x03, &encoded),
            Err(ControlError::Invalid("candidate count"))
        );
    }
    for count in [1, MAX_HOPS as u8 + 1] {
        assert!(
            request(count, DATA_FRAME_MIN as u16).encode().is_err(),
            "Request count {count}"
        );
        let mut encoded = request(2, DATA_FRAME_MIN as u16).encode().unwrap();
        encoded[96] = count;
        assert_eq!(
            Payload::decode(0x06, &encoded),
            Err(ControlError::Invalid("hop count"))
        );
    }
}

#[test]
fn golden_unknown_extensions() {
    let payload = Payload::Ack {
        id: [1; 16],
        stage: 0,
    };
    // CURRENT behavior: unknown non-critical TLVs are skipped, not preserved
    // by decode/re-encode. This is extensibility, not trailing-byte tolerance.
    for (tlv, expected) in [
        (
            &[0x12, 0x34, 0, 1, 0xa5][..],
            "0101010101010101010101010101010100000512340001a5",
        ),
        (
            &[0x12, 0x34, 0, 0, 0x12, 0x35, 0, 1, 0xa5][..],
            "010101010101010101010101010101010000091234000012350001a5",
        ),
    ] {
        let encoded = with_extensions(&payload, tlv);
        assert_eq!(hex(&encoded), expected, "Ack: unknown non-critical TLVs");
        let decoded = Payload::decode(0x0f, &encoded).unwrap();
        assert_eq!(decoded, payload);
        assert_golden("ack_min", &decoded, &decoded.encode().unwrap());
    }
    let critical = with_extensions(&payload, &[0x92, 0x34, 0, 1, 0xa5]);
    assert_eq!(
        hex(&critical),
        "0101010101010101010101010101010100000592340001a5",
        "Ack: unknown critical TLV"
    );
    assert_eq!(
        Payload::decode(0x0f, &critical),
        Err(ControlError::Extensions("unknown critical tlv"))
    );
    let management = Payload::Management {
        message: vec![0xa5],
    };
    assert_eq!(
        Payload::decode(0x14, &with_extensions(&management, &[0x12, 0x34, 0, 0])),
        Err(ControlError::Extensions(
            "management extensions must be empty"
        ))
    );
}

// Only for samples whose canonical encoding has an empty extension block.
fn with_extensions(payload: &Payload, extensions: &[u8]) -> Vec<u8> {
    let mut encoded = payload.encode().unwrap();
    let end = encoded.len();
    assert_eq!(&encoded[end - 2..], &[0, 0]);
    encoded[end - 2..].copy_from_slice(&(extensions.len() as u16).to_be_bytes());
    encoded.extend_from_slice(extensions);
    encoded
}

#[test]
fn golden_extension_limits_are_enforced() {
    let payload = Payload::Ack {
        id: [1; 16],
        stage: 0,
    };
    for size in [MAX_EXTENSION_BYTES, MAX_EXTENSION_BYTES + 1] {
        let mut extensions = vec![0xa5; size];
        extensions[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        extensions[2..4].copy_from_slice(&((size - 4) as u16).to_be_bytes());
        let decoded = Payload::decode(0x0f, &with_extensions(&payload, &extensions));
        if size == MAX_EXTENSION_BYTES {
            assert_eq!(decoded.unwrap(), payload, "Ack: maximum extension bytes");
        } else {
            assert_eq!(
                decoded,
                Err(ControlError::Extensions("extension block too large"))
            );
        }
    }
    let mut extensions = Vec::new();
    for ty in 1..=MAX_EXTENSIONS as u16 + 1 {
        extensions.extend_from_slice(&(0x200 + ty).to_be_bytes());
        extensions.extend_from_slice(&[0, 0]);
        if usize::from(ty) == MAX_EXTENSIONS {
            assert_eq!(
                Payload::decode(0x0f, &with_extensions(&payload, &extensions)).unwrap(),
                payload,
                "Ack: maximum TLV count"
            );
        }
    }
    assert_eq!(
        Payload::decode(0x0f, &with_extensions(&payload, &extensions)),
        Err(ControlError::Extensions("too many tlvs"))
    );
}

#[test]
fn peering_golden_payloads() {
    let instance = [0x11; PEERING_INSTANCE_LEN];
    let prefix = "11".repeat(PEERING_INSTANCE_LEN);
    let signal = Payload::PeeringSignal {
        instance: Box::new(instance),
        step: 1,
        cookie: [0x22; 16],
        noise: vec![0x33, 0x44],
        grant: vec![0x55, 0x66, 0x77],
    };
    let admit = Payload::PeeringAdmit {
        instance: Box::new(instance),
        noise: vec![0x33, 0x44],
        grant: vec![0x55, 0x66, 0x77],
    };
    assert_eq!(signal.code(), 0x18);
    assert_eq!(
        hex(&signal.encode().unwrap()),
        format!(
            "00ce{prefix}01{}0002334400035566770005800d000102",
            "22".repeat(16)
        )
    );
    assert_eq!(admit.code(), 0x19);
    assert_eq!(
        hex(&admit.encode().unwrap()),
        format!("00ce{prefix}0002334400035566770005800d000102")
    );
}

#[test]
fn peering_existing_signal_golden_regression() {
    assert_eq!(signal(1, None).code(), 0x01);
    assert_golden(
        "signal_min",
        &signal(1, None),
        &signal(1, None).encode().unwrap(),
    );
}
