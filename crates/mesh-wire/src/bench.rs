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
//! | 3 | Chunk | 15..=1152 | none |
//! | 4 | Begin | 16 | none |
//! | 5 | End | 18 | Summary |
//! | 6 | Summary | 18 | none |
//!
//! Both stop markers carry the same 12 body bytes, so a Summary never exceeds
//! the End that triggered it. `End::elapsed_ms` is the sender's own duration;
//! `Summary::elapsed_ms` is the receiver's, and only that one may be turned into
//! a receive rate. `Summary::elapsed_ms == 0` means the receiver measured no
//! valid duration: report no rate instead of dividing by zero.
use crate::WireError;
use std::collections::BTreeSet;

pub const MAGIC: [u8; 4] = [0xbe, b'N', b'C', b'H'];
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 6;
/// `run | seq` prefix in bytes; the rest of a Chunk is payload.
const CHUNK_PREFIX: usize = 8;
/// Largest plaintext that still fits a 1200-byte DATA frame including AEAD and HopTag.
pub const MAX_PLAINTEXT: usize = 1152;
pub const MAX_CHUNK: usize = MAX_PLAINTEXT - HEADER_LEN - CHUNK_PREFIX;
/// Distinct Chunk sequences retained per run before further ones are refused.
/// A `Summary` reports at most this many packets, so the count fits a `u16`.
pub const MAX_SEQUENCES: usize = 4096;
/// Longest receive duration a `Summary` may claim, in milliseconds.
pub const MAX_ELAPSED_MS: u16 = 30_000;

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
                if *elapsed_ms > MAX_ELAPSED_MS
                    || usize::from(*received_packets) > MAX_SEQUENCES
                    || usize::from(*received_packets) > *received_bytes as usize
                {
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
                elapsed_ms,
                ..
            } if *elapsed_ms > MAX_ELAPSED_MS
                || usize::from(*received_packets) > MAX_SEQUENCES
                || usize::from(*received_packets) > *received_bytes as usize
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
    sequences: BTreeSet<u32>,
    bytes: u32,
}

impl Receive {
    pub fn new(run: u32) -> Result<Self, WireError> {
        if run == 0 {
            return Err(WireError::Invalid);
        }
        Ok(Self {
            run,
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
        if !self.sequences.contains(&seq) && self.sequences.len() >= MAX_SEQUENCES {
            return Err(WireError::Invalid);
        }
        if !self.sequences.insert(seq) {
            return Ok(false);
        }
        let len = u32::try_from(data_len).map_err(|_| WireError::TooLong)?;
        self.bytes = self.bytes.checked_add(len).ok_or(WireError::Invalid)?;
        Ok(true)
    }

    pub fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Distinct sequences seen; `MAX_SEQUENCES` bounds this to a `u16`.
    pub fn packets(&self) -> u16 {
        self.sequences.len() as u16
    }

    /// Receiver-side `Summary` for this run. `elapsed_ms` is the caller-measured
    /// monotonic duration of the receive window; pass `0` when no valid duration
    /// exists and report no rate rather than a zero-second one.
    pub fn summary(&self, elapsed_ms: u16) -> Result<BenchMessage, WireError> {
        if elapsed_ms > MAX_ELAPSED_MS {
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
