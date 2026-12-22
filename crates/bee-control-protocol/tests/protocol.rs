use bee_control_protocol::{
    CommitPersistedEvent, ErrorCode, decode_challenge, decode_event, decode_request, encode_challenge, encode_event,
    encode_request, encode_request_frame, encode_response_frame, frame, proto,
};
use ed25519_dalek::SigningKey;

fn status(id: &str) -> proto::Request {
    proto::Request {
        id: id.to_owned(),
        idempotency_key: None,
        operation: Some(proto::request::Operation::NodeStatus(
            proto::NodeStatusRequest::default(),
        )),
    }
}

#[test]
fn frame_layout_and_kind_limits() {
    let payload = b"hello";
    let encoded = frame::encode(frame::KIND_REQUEST, payload).unwrap();
    assert_eq!(&encoded[..4], &(7u32).to_be_bytes());
    assert_eq!(encoded[4], 2);
    assert_eq!(encoded[5], frame::KIND_REQUEST);
    let decoded = frame::decode(&encoded).unwrap();
    assert_eq!(decoded.kind, frame::KIND_REQUEST);
    assert_eq!(decoded.payload, payload);

    assert!(frame::encode(frame::KIND_REQUEST, &vec![0; frame::MAX_REQUEST + 1]).is_err());
    assert!(
        frame::encode(
            frame::KIND_SIGNED_REQUEST,
            &vec![0; frame::MAX_REQUEST + frame::SIGNATURE_LEN + 1]
        )
        .is_err()
    );
    assert!(frame::encode(frame::KIND_SIGNED_REQUEST, &vec![0; frame::MAX_REQUEST + 64]).is_ok());
    assert!(frame::encode(frame::KIND_RESPONSE, &vec![0; frame::MAX_RESPONSE]).is_ok());
    assert!(frame::encode(frame::KIND_CHALLENGE, &[0u8; frame::MAX_CHALLENGE + 1]).is_err());
    assert!(frame::encode(99, b"x").is_err());

    let mut bad = encoded.clone();
    bad[4] = 1;
    assert!(frame::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad[5] = 99;
    assert!(frame::decode(&bad).is_err());
    let mut bad = encoded.clone();
    bad.pop();
    assert!(frame::decode(&bad).is_err());
    let mut too_long = Vec::from(&(u32::MAX).to_be_bytes()[..]);
    too_long.extend_from_slice(&[2, frame::KIND_REQUEST]);
    assert!(!frame::valid_length_field(u32::MAX));
}

#[test]
fn auth_signing_input_is_v2_and_verifies() {
    let network = [0x11; 6];
    let nonce = [0x22; 32];
    let request = b"request-bytes";
    let input = bee_control_protocol::auth::admin_input(&network, &nonce, request);
    assert_eq!(&input[..21], b"bee-admin-request-v2\0");
    assert_eq!(&input[21..27], &network);
    assert_eq!(&input[27..59], &nonce);
    assert_eq!(input.len(), 91);

    let key = SigningKey::from_bytes(&[3; 32]);
    let challenge = bee_control_protocol::auth::Challenge::new(network, nonce);
    let signature = bee_control_protocol::auth::sign_request(&key, &challenge, request);
    bee_control_protocol::auth::verify_request(&key.verifying_key().to_bytes(), &challenge, request, &signature)
        .unwrap();
    assert!(
        bee_control_protocol::auth::verify_request(
            &key.verifying_key().to_bytes(),
            &bee_control_protocol::auth::Challenge::new(network, [0x23; 32]),
            request,
            &signature
        )
        .is_err()
    );
}

#[test]
fn challenge_round_trip_is_strict() {
    let challenge = bee_control_protocol::auth::Challenge::new([1; 6], [2; 32]);
    let bytes = encode_challenge(&challenge).unwrap();
    assert!(bytes.len() <= frame::MAX_CHALLENGE);
    assert_eq!(decode_challenge(&bytes).unwrap(), challenge);
    // Missing nonce.
    let bad = [0x0a, 6, 1, 1, 1, 1, 1, 1];
    assert!(decode_challenge(&bad).is_err());
    // Wrong length is rejected before allocation.
    let bad = [
        0x0a, 5, 1, 1, 1, 1, 1, 0x12, 32, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        2, 2, 2, 2, 2, 2, 2, 2,
    ];
    assert!(decode_challenge(&bad).is_err());
}

#[test]
fn rejects_unknown_duplicate_conflicting_and_truncated_wire_fields() {
    let request = status("check-1");
    let bytes = encode_request(&request).unwrap();

    // Unknown field number 99.
    let mut unknown = bytes.clone();
    unknown.extend_from_slice(&[0x98, 0x06, 0x00]);
    let error = decode_request(&unknown).unwrap_err();
    assert_eq!(error.reply_id(), Some("check-1"));
    assert_eq!(error.code(), ErrorCode::InvalidArgument);

    // Duplicate id field.
    let mut duplicate = bytes.clone();
    let id_field_len = 2 + "check-1".len();
    duplicate.extend_from_slice(&bytes[..id_field_len]);
    assert!(decode_request(&duplicate).is_err());

    // Conflicting oneof: append a node_stop operation (field 11, empty message).
    let mut conflict = bytes.clone();
    conflict.extend_from_slice(&[0x5a, 0x00]);
    assert!(decode_request(&conflict).is_err());

    // Truncated payload and wrong wire type for id.
    assert!(decode_request(&bytes[..bytes.len() - 1]).is_err());
    let mut wrong_wire = Vec::new();
    wrong_wire.extend_from_slice(&[0x08, 0x01]); // field 1 varint instead of string
    assert!(decode_request(&wrong_wire).is_err());
}

#[test]
fn id_and_key_validation_and_extraction() {
    let long_wire = {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0x0a]);
        wire.push(0x81);
        wire.push(0x01);
        wire.extend_from_slice("a".repeat(129).as_bytes());
        // node_status operation field 10, empty message
        wire.extend_from_slice(&[0x52, 0x00]);
        wire
    };
    let rejected = decode_request(&long_wire).unwrap_err();
    assert_eq!(rejected.reply_id(), None);

    // Invalid idempotency key is rejected while keeping the valid id.
    let bad_key = status("id-1");
    let mut wire = encode_request(&bad_key).unwrap();
    // Append a short key field value; field 2 is currently absent.
    wire.extend_from_slice(&[0x12, 0x03, b'a', b'b', b'c']);
    let rejected = decode_request(&wire).unwrap_err();
    assert_eq!(rejected.reply_id(), Some("id-1"));
    assert_eq!(rejected.code(), ErrorCode::InvalidArgument);
}

#[test]
fn events_round_trip_and_invalid_kind() {
    let event = CommitPersistedEvent {
        id: Some("sub-1".to_owned()),
        network: [1; 6],
        epoch: 2,
        seq: 3,
        commit_id: [4; 32],
    };
    let mut bytes = encode_event(&event).unwrap();
    assert_eq!(decode_event(&bytes).unwrap(), event);
    bytes.extend_from_slice(&[0x1a, 0]);
    assert!(decode_event(&bytes).is_err());
}

#[test]
fn request_frame_uses_expected_kind() {
    let request = status("id-1");
    let frame = encode_request_frame(&request, None).unwrap();
    let decoded = frame::decode(&frame).unwrap();
    assert_eq!(decoded.kind, frame::KIND_REQUEST);
    let signature = [7u8; 64];
    let frame = encode_request_frame(&request, Some(&signature)).unwrap();
    let decoded = frame::decode(&frame).unwrap();
    assert_eq!(decoded.kind, frame::KIND_SIGNED_REQUEST);
    assert_eq!(&decoded.payload[..64], &signature);
    let response = proto::Response {
        id: Some("id-1".into()),
        outcome: Some(proto::response::Outcome::LocalStop(proto::Empty {})),
    };
    let frame = encode_response_frame(&response).unwrap();
    let decoded = frame::decode(&frame).unwrap();
    assert_eq!(decoded.kind, frame::KIND_RESPONSE);
}
