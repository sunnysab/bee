//! Property tests for the frozen DATA v1 header and frame classification.
use mesh_wire::{DATA_PREFIX, DataHeader, FrameKind, HEADER_LEN, MIN_LEN, WireError, classify};
use proptest::prelude::*;

/// Frame with a valid DATA prefix and `ttl`/`label`/`counter` header fields.
fn raw_frame(ttl: u8, label: u16, counter: u64) -> Vec<u8> {
    let mut frame = vec![0u8; MIN_LEN];
    frame[0] = DATA_PREFIX;
    frame[1] = ttl;
    frame[2..4].copy_from_slice(&label.to_be_bytes());
    frame[4..12].copy_from_slice(&counter.to_be_bytes());
    frame
}

proptest! {
    /// Encode/decode roundtrips every nonzero ttl/label and any counter.
    #[test]
    fn data_header_roundtrip(ttl in 1u8..=u8::MAX, label in 1u16..=u16::MAX, counter: u64) {
        let header = DataHeader { ttl, label, counter };
        let prefix = header.encode_prefix().unwrap();
        prop_assert_eq!(prefix[0], DATA_PREFIX);
        prop_assert_eq!(&prefix[1..], &raw_frame(ttl, label, counter)[1..HEADER_LEN]);
        let frame = raw_frame(ttl, label, counter);
        prop_assert_eq!(DataHeader::decode(&frame), Ok(header));
    }

    /// encode_prefix is the exact inverse of decode for all accepted headers.
    #[test]
    fn encode_matches_decode(ttl in 1u8..=u8::MAX, label in 1u16..=u16::MAX, counter: u64) {
        let header = DataHeader { ttl, label, counter };
        let mut frame = header.encode_prefix().unwrap().to_vec();
        frame.extend([0u8; 16]);
        prop_assert_eq!(DataHeader::decode(&frame), Ok(header));
    }

    /// Every length in [MIN_LEN, u16::MAX] is accepted with a well-formed header.
    #[test]
    fn accepted_length_range(len in MIN_LEN..=u16::MAX as usize) {
        let mut frame = vec![0u8; len];
        frame[0] = DATA_PREFIX;
        frame[1] = 1;
        frame[3] = 1;
        prop_assert_eq!(
            DataHeader::decode(&frame),
            Ok(DataHeader { ttl: 1, label: 1, counter: 0 })
        );
    }

    /// Below MIN_LEN is Short regardless of the bytes.
    #[test]
    fn short_frames_rejected(len in 0usize..MIN_LEN) {
        prop_assert_eq!(DataHeader::decode(&vec![DATA_PREFIX; len]), Err(WireError::Short));
    }

    /// One byte over u16::MAX is TooLong.
    #[test]
    fn oversize_frames_rejected(extra in 0usize..=4096) {
        let len = u16::MAX as usize + 1 + extra;
        prop_assert_eq!(DataHeader::decode(&vec![DATA_PREFIX; len]), Err(WireError::TooLong));
    }

    /// Zero ttl or zero label is Invalid; anything else decodes.
    #[test]
    fn zero_ttl_or_label_invalid(ttl: u8, label: u16) {
        let expected = if ttl == 0 || label == 0 {
            Err(WireError::Invalid)
        } else {
            Ok(DataHeader { ttl, label, counter: 0 })
        };
        prop_assert_eq!(DataHeader::decode(&raw_frame(ttl, label, 0)), expected);
    }

    /// encode_prefix rejects the same zero fields.
    #[test]
    fn encode_rejects_zero_fields(ttl: u8, label: u16, counter: u64) {
        let header = DataHeader { ttl, label, counter };
        if ttl == 0 || label == 0 {
            prop_assert_eq!(header.encode_prefix(), Err(WireError::Invalid));
        } else {
            prop_assert_eq!(
                &header.encode_prefix().unwrap()[..],
                &raw_frame(ttl, label, counter)[..HEADER_LEN]
            );
        }
    }

    /// Any non-0x11 prefix on an otherwise valid header is a Type error.
    #[test]
    fn wrong_type_rejected(prefix: u8, ttl in 1u8..=u8::MAX, label in 1u16..=u16::MAX) {
        prop_assume!(prefix != DATA_PREFIX && prefix != mesh_wire::fragment::DATA_PREFIX);
        let mut frame = raw_frame(ttl, label, 0);
        frame[0] = prefix;
        prop_assert_eq!(DataHeader::decode(&frame), Err(WireError::Type));
    }

    /// Arbitrary bytes up to a bounded size never panic in decode or classify.
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let _ = DataHeader::decode(&bytes);
        let _ = classify(&bytes);
    }

    /// The DATA prefix wins for any trailing bytes.
    #[test]
    fn data_prefix_classifies_as_data(rest in prop::collection::vec(any::<u8>(), 0..=64)) {
        let mut frame = vec![DATA_PREFIX];
        frame.extend(rest);
        prop_assert_eq!(classify(&frame), FrameKind::Data);
    }

    /// The MCTL prefix classifies as Control for any trailing bytes.
    #[test]
    fn mctl_prefix_classifies_as_control(rest in prop::collection::vec(any::<u8>(), 0..=64)) {
        let mut frame = b"MCTL".to_vec();
        frame.extend(rest);
        prop_assert_eq!(classify(&frame), FrameKind::Control);
    }

    /// Short frames that carry neither DATA nor MCTL prefix are Unknown.
    #[test]
    fn non_prefix_short_frames_unknown(
        prefix: u8,
        rest in prop::collection::vec(any::<u8>(), 0..16),
    ) {
        prop_assume!(prefix != DATA_PREFIX && prefix != mesh_wire::fragment::DATA_PREFIX && prefix != b'M');
        let mut frame = vec![prefix];
        frame.extend(rest);
        prop_assert_eq!(classify(&frame), FrameKind::Unknown);
    }

    /// A well-formed STUN frame (cookie, exact length, 4-byte attributes) is Stun.
    #[test]
    fn stun_exact_length_classifies(len in 0u16..=1024) {
        prop_assume!(len % 4 == 0);
        let mut frame = vec![0u8; 20 + len as usize];
        frame[2..4].copy_from_slice(&len.to_be_bytes());
        frame[1] = 1;
        frame[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        prop_assert_eq!(classify(&frame), FrameKind::Stun);
    }

    /// A STUN length field that disagrees with the real frame length is Unknown.
    #[test]
    fn stun_length_mismatch_unknown(len in 1u16..=1024) {
        prop_assume!(len % 4 == 0);
        let mut frame = vec![0u8; 20 + len as usize];
        frame[2..4].copy_from_slice(&(len + 4).to_be_bytes());
        frame[1] = 1;
        frame[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        prop_assert_eq!(classify(&frame), FrameKind::Unknown);
    }

    /// A wrong magic cookie makes an otherwise exact STUN frame Unknown.
    #[test]
    fn stun_bad_cookie_unknown(len in 0u16..=256, cookie: [u8; 4]) {
        prop_assume!(len % 4 == 0);
        prop_assume!(cookie != [0x21, 0x12, 0xa4, 0x42]);
        let mut frame = vec![0u8; 20 + len as usize];
        frame[2..4].copy_from_slice(&len.to_be_bytes());
        frame[1] = 1;
        frame[4..8].copy_from_slice(&cookie);
        prop_assert_eq!(classify(&frame), FrameKind::Unknown);
    }
}
