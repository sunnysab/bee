//! Bench plaintext carried inside one end-to-end `0x11` DATA frame.
//!
//! A Bench message replaces the whole decrypted payload. The 12-byte DATA
//! header, TTL/Label/Counter accounting, AEAD tag and any HopTag stay exactly as
//! for an IP packet, so relays forward and drops behave unchanged. The first
//! plaintext byte is `0xbe`, which no legal IPv4 (`0x4*`) or IPv6 (`0x6*`)
//! packet can start with; a Bench payload therefore cannot be confused with
//! inner traffic and never reaches the TUN device.
//!
//! These helpers neither authenticate nor authorize. Decode only plaintext that
//! `Session::decrypt_e2e` returned, and let the daemon own time, traffic,
//! concurrency and rate limits.
//!
//! | Kind | Message | Bytes | Reply |
//! |---|---|---|---|
//! | 1 | Ping | 14 | Pong |
//! | 2 | Pong | 14 | none |
//! | 3 | Chunk | 15..=1156 | none |
//! | 4 | Begin | 16 | none |
//! | 5 | End | 18 | Summary |
//! | 6 | Summary | 18 | none |
//!
//! Both stop markers carry the same 12 body bytes, so a Summary never exceeds
//! the End that triggered it. `End::elapsed_ms` is the sender's own duration;
//! `Summary::elapsed_ms` is the receiver's, and only that one may be turned into
//! a receive rate. `Summary::elapsed_ms == 0` means the receiver measured no
//! valid duration: report no rate instead of dividing by zero.
use crate::{DATA_FRAME_MIN, HOP_TAG_LEN, TAG_LEN, WireError};
use std::collections::BTreeSet;

pub const MAGIC: [u8; 4] = [0xbe, b'N', b'C', b'H'];
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 6;
/// `run | seq` prefix in bytes; the rest of a Chunk is payload.
const CHUNK_PREFIX: usize = 8;
/// Largest plaintext that still fits a 1200-byte DATA frame including AEAD and HopTag.
pub const MAX_PLAINTEXT: usize = DATA_FRAME_MIN - crate::HEADER_LEN - TAG_LEN - HOP_TAG_LEN;
pub const MAX_CHUNK: usize = MAX_PLAINTEXT - HEADER_LEN - CHUNK_PREFIX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchMessage {
    /// One latency sample; the peer answers with the same sequence number.
    Ping {
        run: u32,
        seq: u32,
    },
    Pong {
        run: u32,
        seq: u32,
    },
    /// One-way payload; a repeated sequence must not be counted again.
    Chunk {
        run: u32,
        seq: u32,
        data: Vec<u8>,
    },
    /// Start marker with the limits the daemon granted this run.
    Begin {
        run: u32,
        budget_ms: u16,
        budget_bytes: u32,
    },
    /// Stop marker; the receiver answers with its own Summary.
    End {
        run: u32,
        sent_bytes: u32,
        elapsed_ms: u32,
    },
    /// Receiver-side totals over distinct sequences only.
    /// `elapsed_ms` is the receiver's monotonic duration; `0` means unmeasured.
    Summary {
        run: u32,
        received_bytes: u32,
        received_packets: u16,
        elapsed_ms: u16,
    },
}

impl BenchMessage {
    pub fn kind(&self) -> u8 {
        match self {
            Self::Ping { .. } => 1,
            Self::Pong { .. } => 2,
            Self::Chunk { .. } => 3,
            Self::Begin { .. } => 4,
            Self::End { .. } => 5,
            Self::Summary { .. } => 6,
        }
    }

    /// Canonical encoding: 6-byte header, then fixed fields, then any Chunk data.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(HEADER_LEN + 12);
        out.extend(MAGIC);
        out.push(VERSION);
        out.push(self.kind());
        let run = match self {
            Self::Ping { run, .. }
            | Self::Pong { run, .. }
            | Self::Chunk { run, .. }
            | Self::Begin { run, .. }
            | Self::End { run, .. }
            | Self::Summary { run, .. } => *run,
        };
        if run == 0 {
            return Err(WireError::Invalid);
        }
        out.extend(run.to_be_bytes());
        match self {
            Self::Ping { seq, .. } | Self::Pong { seq, .. } => out.extend(seq.to_be_bytes()),
            Self::Chunk { seq, data, .. } => {
                if data.is_empty() || data.len() > MAX_CHUNK {
                    return Err(WireError::Invalid);
                }
                out.extend(seq.to_be_bytes());
                out.extend(data);
            }
            Self::Begin {
                budget_ms,
                budget_bytes,
                ..
            } => {
                if *budget_ms == 0 || *budget_bytes == 0 {
                    return Err(WireError::Invalid);
                }
                out.extend(budget_ms.to_be_bytes());
                out.extend(budget_bytes.to_be_bytes());
            }
            Self::End {
                sent_bytes,
                elapsed_ms,
                ..
            } => {
                out.extend(sent_bytes.to_be_bytes());
                out.extend(elapsed_ms.to_be_bytes());
            }
            Self::Summary {
                received_bytes,
                received_packets,
                elapsed_ms,
                ..
            } => {
                if u32::from(*received_packets) > *received_bytes {
                    return Err(WireError::Invalid);
                }
                out.extend(received_bytes.to_be_bytes());
                out.extend(received_packets.to_be_bytes());
                out.extend(elapsed_ms.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// Strict: exactly one message, no trailing or missing bytes.
    pub fn decode(p: &[u8]) -> Result<Self, WireError> {
        if p.len() < HEADER_LEN {
            return Err(WireError::Short);
        }
        if p.len() > MAX_PLAINTEXT {
            return Err(WireError::TooLong);
        }
        if p[..MAGIC.len()] != MAGIC || p[4] != VERSION {
            return Err(WireError::Type);
        }
        let kind = p[5];
        let body = &p[HEADER_LEN..];
        if !(1..=6).contains(&kind) {
            return Err(WireError::Type);
        }
        if body.len() < 4 {
            return Err(WireError::Short);
        }
        let run = be32(&body[..4]);
        let message = match kind {
            1 => {
                exact(body, 8)?;
                Self::Ping {
                    run,
                    seq: be32(&body[4..8]),
                }
            }
            2 => {
                exact(body, 8)?;
                Self::Pong {
                    run,
                    seq: be32(&body[4..8]),
                }
            }
            3 => {
                if body.len() < CHUNK_PREFIX {
                    return Err(WireError::Short);
                }
                if body.len() == CHUNK_PREFIX {
                    return Err(WireError::Invalid);
                }
                if body.len() > CHUNK_PREFIX + MAX_CHUNK {
                    return Err(WireError::TooLong);
                }
                Self::Chunk {
                    run,
                    seq: be32(&body[4..8]),
                    data: body[CHUNK_PREFIX..].to_vec(),
                }
            }
            4 => {
                exact(body, 10)?;
                Self::Begin {
                    run,
                    budget_ms: u16::from_be_bytes(body[4..6].try_into().expect("length checked")),
                    budget_bytes: be32(&body[6..10]),
                }
            }
            5 => {
                exact(body, 12)?;
                Self::End {
                    run,
                    sent_bytes: be32(&body[4..8]),
                    elapsed_ms: be32(&body[8..12]),
                }
            }
            _ => {
                exact(body, 12)?;
                Self::Summary {
                    run,
                    received_bytes: be32(&body[4..8]),
                    received_packets: u16::from_be_bytes(
                        body[8..10].try_into().expect("length checked"),
                    ),
                    elapsed_ms: u16::from_be_bytes(
                        body[10..12].try_into().expect("length checked"),
                    ),
                }
            }
        };
        let empty_budget = matches!(
            &message,
            BenchMessage::Begin {
                budget_ms,
                budget_bytes,
                ..
            } if *budget_ms == 0 || *budget_bytes == 0
        );
        let bad_summary = matches!(
            &message,
            BenchMessage::Summary {
                received_bytes,
                received_packets,
                ..
            } if u32::from(*received_packets) > *received_bytes
        );
        if run == 0 || empty_budget || bad_summary {
            return Err(WireError::Invalid);
        }
        Ok(message)
    }
}

/// Cheap classification of authenticated plaintext before a full decode.
pub fn is_bench(plaintext: &[u8]) -> bool {
    plaintext.len() >= HEADER_LEN && plaintext[..MAGIC.len()] == MAGIC
}

fn exact(body: &[u8], len: usize) -> Result<(), WireError> {
    if body.len() < len {
        Err(WireError::Short)
    } else if body.len() > len {
        Err(WireError::Invalid)
    } else {
        Ok(())
    }
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().expect("length checked"))
}

/// Receiver-side accounting for one run: distinct Chunk sequences only.
#[derive(Debug)]
pub struct Receive {
    run: u32,
    budget_ms: u16,
    budget_bytes: u32,
    max_packets: u16,
    sequences: BTreeSet<u32>,
    bytes: u32,
}

impl Receive {
    /// Compatibility constructor using the limits of the Summary fields.
    pub fn new(run: u32) -> Result<Self, WireError> {
        Self::with_budget(run, u16::MAX, u32::MAX, u16::MAX)
    }

    /// Account within one admitted run. The caller enforces its monotonic deadline.
    pub fn with_budget(
        run: u32,
        budget_ms: u16,
        budget_bytes: u32,
        max_packets: u16,
    ) -> Result<Self, WireError> {
        if run == 0 || budget_ms == 0 || budget_bytes == 0 || max_packets == 0 {
            return Err(WireError::Invalid);
        }
        Ok(Self {
            run,
            budget_ms,
            budget_bytes,
            max_packets,
            sequences: BTreeSet::new(),
            bytes: 0,
        })
    }

    pub fn run(&self) -> u32 {
        self.run
    }

    /// Returns whether this Chunk added bytes; a repeated sequence adds nothing.
    pub fn observe(&mut self, seq: u32, data_len: usize) -> Result<bool, WireError> {
        if data_len == 0 || data_len > MAX_CHUNK {
            return Err(WireError::Invalid);
        }
        if self.sequences.contains(&seq) {
            return Ok(false);
        }
        let bytes = self
            .bytes
            .checked_add(data_len as u32)
            .ok_or(WireError::Invalid)?;
        if self.packets() >= self.max_packets || bytes > self.budget_bytes {
            return Err(WireError::Invalid);
        }
        self.sequences.insert(seq);
        self.bytes = bytes;
        Ok(true)
    }

    pub fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Distinct sequences seen, bounded by the run's packet budget.
    pub fn packets(&self) -> u16 {
        self.sequences.len() as u16
    }

    /// Receiver-side `Summary` for this run. `elapsed_ms` is the caller-measured
    /// monotonic duration of the receive window; pass `0` when no valid duration
    /// exists and report no rate rather than a zero-second one.
    pub fn summary(&self, elapsed_ms: u16) -> Result<BenchMessage, WireError> {
        if elapsed_ms > self.budget_ms {
            return Err(WireError::Invalid);
        }
        Ok(BenchMessage::Summary {
            run: self.run,
            received_bytes: self.bytes,
            received_packets: self.packets(),
            elapsed_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_accepts_full_run_ranges_and_rejects_inconsistent_totals() {
        for elapsed_ms in [0, 30_001, u16::MAX] {
            let summary = BenchMessage::Summary {
                run: 1,
                received_bytes: u32::from(u16::MAX),
                received_packets: u16::MAX,
                elapsed_ms,
            };
            let mut wire = summary.encode().unwrap();
            assert_eq!(BenchMessage::decode(&wire).unwrap(), summary);
            wire[10..14].fill(0);
            assert!(BenchMessage::decode(&wire).is_err());
        }
        let begin = BenchMessage::Begin {
            run: 1,
            budget_ms: u16::MAX,
            budget_bytes: u32::MAX,
        };
        let mut wire = begin.encode().unwrap();
        assert_eq!(BenchMessage::decode(&wire).unwrap(), begin);
        wire[10..12].fill(0);
        assert!(BenchMessage::decode(&wire).is_err());
        assert!(
            BenchMessage::Summary {
                run: 1,
                received_bytes: 9,
                received_packets: 10,
                elapsed_ms: 1
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn largest_chunk_fits_data_floor_with_both_tags() {
        assert_eq!(MAX_PLAINTEXT, 1156);
        let mut chunk = BenchMessage::Chunk {
            run: 1,
            seq: u32::MAX,
            data: vec![0; MAX_CHUNK],
        };
        let mut wire = chunk.encode().unwrap();
        assert_eq!(
            wire.len() + crate::HEADER_LEN + TAG_LEN + HOP_TAG_LEN,
            DATA_FRAME_MIN
        );
        assert_eq!(BenchMessage::decode(&wire).unwrap(), chunk);
        wire.push(0);
        assert!(matches!(
            BenchMessage::decode(&wire),
            Err(WireError::TooLong)
        ));
        if let BenchMessage::Chunk { data, .. } = &mut chunk {
            data.push(0);
        }
        assert!(chunk.encode().is_err());
    }

    #[test]
    fn run_budget_rejection_is_atomic_and_duplicates_are_free_at_capacity() {
        for (run, ms, bytes, packets) in [(0, 1, 1, 1), (1, 0, 1, 1), (1, 1, 0, 1), (1, 1, 1, 0)] {
            assert!(Receive::with_budget(run, ms, bytes, packets).is_err());
        }
        let mut receive = Receive::with_budget(1, 31_000, 5, 2).unwrap();
        assert!(receive.observe(u32::MAX, 2).unwrap());
        assert!(receive.observe(0, 4).is_err());
        assert_eq!((receive.bytes(), receive.packets()), (2, 1));
        assert!(receive.observe(0, 3).unwrap());
        assert!(!receive.observe(0, MAX_CHUNK).unwrap());
        assert!(receive.observe(1, 1).is_err());
        assert_eq!((receive.bytes(), receive.packets()), (5, 2));
        assert!(receive.summary(31_001).is_err());
        assert_eq!(
            receive.summary(31_000).unwrap(),
            BenchMessage::Summary {
                run: 1,
                received_bytes: 5,
                received_packets: 2,
                elapsed_ms: 31_000,
            }
        );
        let mut receive = Receive::with_budget(1, 1, 100, 1).unwrap();
        assert!(receive.observe(1, 1).unwrap());
        assert!(receive.observe(2, 1).is_err());
        assert_eq!((receive.bytes(), receive.packets()), (1, 1));
    }

    #[test]
    fn compatibility_receiver_is_not_limited_to_4096_sequences() {
        let mut receive = Receive::new(1).unwrap();
        for seq in (0..u32::from(u16::MAX)).rev() {
            assert!(receive.observe(seq, 1).unwrap());
        }
        assert!(receive.observe(u32::MAX, 1).is_err());
        assert!(!receive.observe(0, 1).unwrap());
        assert_eq!(receive.packets(), u16::MAX);
        assert!(receive.summary(u16::MAX).unwrap().encode().is_ok());
    }
}
