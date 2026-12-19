//! Shared bounded replay bitmap. Callers must authenticate before committing.
//! A mutable borrow serializes each check/authenticate/commit transaction.
pub(crate) struct Replay {
    highest: u64,
    bits: Vec<u64>,
}
impl Default for Replay {
    fn default() -> Self {
        Self::new(4096).expect("fixed valid replay window")
    }
}

impl Replay {
    /// Configuration is local and bounded; it never comes from an input packet.
    pub(crate) fn new(bits: usize) -> crate::Result<Self> {
        if !(64..=65536).contains(&bits) || !bits.is_multiple_of(64) {
            return Err(crate::Error::Decode(crate::DecodeError::InvalidValue {
                field: "replay window",
                reason: "must be a multiple of 64 between 64 and 65536 bits",
            }));
        }
        Ok(Self {
            highest: 0,
            bits: vec![0; bits / 64],
        })
    }

    pub(crate) fn allows(&self, counter: u64) -> bool {
        bee_dataplane::replay::allows(self.highest, &self.bits, counter)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn unused(&self) -> bool {
        self.bits.iter().all(|word| *word == 0)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn write_window(&self, output: &mut Vec<u8>) {
        output.extend(self.highest.to_be_bytes());
        for word in &self.bits {
            output.extend(word.to_be_bytes());
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_window(&mut self, input: &[u8]) -> crate::Result<()> {
        if input.len() != (1 + self.bits.len()) * 8 {
            return Err(crate::DecodeError::length(
                "replay window",
                (1 + self.bits.len()) * 8,
                input.len(),
            )
            .into());
        }
        self.highest = u64::from_be_bytes(input[..8].try_into().expect("窗口上界"));
        for (word, bytes) in self.bits.iter_mut().zip(input[8..].as_chunks::<8>().0) {
            *word = u64::from_be_bytes(*bytes);
        }
        if self.highest != 0 && self.allows(self.highest) {
            return Err(crate::Error::Decode(crate::DecodeError::InvalidValue {
                field: "replay window",
                reason: "highest counter is not marked as received",
            }));
        }
        Ok(())
    }

    pub(crate) fn commit(&mut self, counter: u64) -> bool {
        bee_dataplane::replay::commit(&mut self.highest, &mut self.bits, counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Error,
        hop::IngressAuth,
        session::tests::{ip, pair},
    };
    use std::sync::Arc;

    #[test]
    fn window_is_locally_bounded_and_accepts_gaps_and_reordering() {
        for bits in [0, 1, 63, 65, 65537, usize::MAX] {
            assert!(matches!(
                Replay::new(bits),
                Err(crate::Error::Decode(crate::DecodeError::InvalidValue {
                    field: "replay window",
                    reason: "must be a multiple of 64 between 64 and 65536 bits"
                }))
            ));
        }
        for bits in [64, 2048, 4096, 65536] {
            let mut window = Replay::new(bits).unwrap();
            window.commit(10);
            window.commit(100_000);
            assert!(!window.allows(10));
            assert!(!window.allows(100_000));
            assert!(window.allows(99_999));
            window.commit(99_999);
            assert!(!window.allows(99_999));
            assert!(!window.allows(100_000 - bits as u64));
            assert!(window.allows(100_001 - bits as u64));
            window.commit(u64::MAX);
            assert!(!window.allows(u64::MAX));
            assert!(window.allows(u64::MAX - 1));
        }
    }

    /// Counts of one bounded path-skew case; the printed line is the machine record.
    struct Skew {
        produced: u64,
        hop_accepted: u64,
        e2e_accepted: u64,
        late_drops: u64,
        unique_counters: u64,
        max_retained_frames: u64,
    }

    /// One sending Session numbers every frame, each Label owns its own 2048-bit
    /// Hop window on its own Path, and every frame ends in the same receiving
    /// Session. Frames carry a due time, are delivered in `(due, counter)` order,
    /// and nothing sleeps: the buffer never exceeds 16_000 frames.
    fn replay_skew(pps: u64) -> Skew {
        const FRAMES: u64 = 16_000;
        const FAST_US: u64 = 20_000;
        const SLOW_US: u64 = 100_000;
        const HOP_WINDOW: usize = 2048;
        const E2E_WINDOW: u64 = crate::session::WINDOW;

        struct Frame {
            due_us: u64,
            counter: u64,
            label: u16,
            wire: Vec<u8>,
        }

        let network = [1; 6];
        let (fast_path, slow_path) = ([0x51; 16], [0x52; 16]);
        let (fast_key, _) = crate::hop::derive(
            network,
            [0x22; 32],
            [0x33; 32],
            &[0xa1; 32],
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        let (slow_key, _) = crate::hop::derive(
            network,
            [0x22; 32],
            [0x33; 32],
            &[0xb2; 32],
            &[3; 32],
            &[4; 32],
        )
        .unwrap();
        let (fast_key, slow_key) = (Arc::new(fast_key), Arc::new(slow_key));
        // Ingress state is per Label; end-to-end state is one Session for both Paths.
        let mut fast =
            IngressAuth::new(100, fast_path, 1, Arc::clone(&fast_key), HOP_WINDOW).unwrap();
        let mut slow =
            IngressAuth::new(101, slow_path, 1, Arc::clone(&slow_key), HOP_WINDOW).unwrap();

        let (sender, mut receiver) = pair();
        let packet = ip();
        let interval_us = 1_000_000 / pps;
        assert_eq!(interval_us * pps, 1_000_000);

        let mut frames = Vec::with_capacity(FRAMES as usize);
        let mut slow_produced = 0;
        for index in 0..FRAMES {
            // 9:1 split. A Label stays on one Path, so its own Hop arrivals stay ordered;
            // the shared Counter may legally show large gaps without being stale.
            let on_slow = index % 10 == 9;
            let (label, path, key, delay_us) = if on_slow {
                slow_produced += 1;
                (101, slow_path, &slow_key, SLOW_US)
            } else {
                (100, fast_path, &fast_key, FAST_US)
            };
            let frame = sender.encrypt(&packet, label, 8, 0).unwrap();
            let counter = bee_wire::DataHeader::decode(&frame).unwrap().counter;
            assert_eq!(counter, index, "one Session must never reset its Counter");
            let tag = key.tag(path, 1, &frame).unwrap();
            let mut wire = frame;
            wire.extend(tag);
            frames.push(Frame {
                due_us: index * interval_us + delay_us,
                counter,
                label,
                wire,
            });
        }
        assert_eq!(slow_produced, FRAMES / 10);
        let produced = frames.len() as u64;
        assert!(produced <= 16_000);
        let unique_counters = {
            let counters: std::collections::BTreeSet<_> =
                frames.iter().map(|frame| frame.counter).collect();
            assert_eq!(
                counters.len() as u64,
                produced,
                "expected counters must be unique"
            );
            counters.len() as u64
        };
        frames.sort_by_key(|frame| (frame.due_us, frame.counter));

        let mut hop_accepted = 0u64;
        let mut e2e_accepted = 0u64;
        let mut late_drops = 0u64;
        let mut highest = None::<u64>;

        // Peak frames in flight: at each send instant, drop the frames already due and
        // keep the rest; a real queue would hold exactly these, so this bounds it.
        let mut in_flight = 0i64;
        let mut due_head = 0usize;
        let mut max_retained = 0i64;
        for index in 0..produced as usize {
            in_flight += 1;
            let now = index as u64 * interval_us;
            while due_head < frames.len() && frames[due_head].due_us <= now {
                in_flight -= 1;
                due_head += 1;
            }
            max_retained = max_retained.max(in_flight);
        }
        assert!((1..=produced as i64).contains(&max_retained));
        let max_retained = max_retained as u64;

        for frame in &frames {
            let auth = if frame.label == 100 {
                &mut fast
            } else {
                &mut slow
            };
            let len = auth
                .verify(&frame.wire)
                .expect("every frame must pass its own Label Hop window");
            hop_accepted += 1;
            match receiver.decrypt(&frame.wire[..len]) {
                Ok(plain) => {
                    assert_eq!(plain, packet);
                    e2e_accepted += 1;
                    highest = Some(highest.map_or(frame.counter, |high| high.max(frame.counter)));
                }
                // Fresh for its Path, but the shared window has already moved past it.
                Err(Error::Session(crate::SessionError::ReplayOrTooOld)) => {
                    let high = highest.expect("a window drop needs a committed counter");
                    let gap = high.saturating_sub(frame.counter);
                    assert!(
                        frame.label == 101 && gap >= E2E_WINDOW,
                        "late drop must be window depth on the slow Label: label={} gap={gap}",
                        frame.label
                    );
                    late_drops += 1;
                }
                Err(other) => panic!("unexpected E2E error: {other:?}"),
            }
        }

        println!(
            "REPLAY_SKEW pps={pps} fast_delay_us={FAST_US} slow_delay_us={SLOW_US} produced={produced} hop_accepted={hop_accepted} e2e_accepted={e2e_accepted} late_drops={late_drops} unique_counters={unique_counters} max_retained_frames={max_retained}"
        );
        Skew {
            produced,
            hop_accepted,
            e2e_accepted,
            late_drops,
            unique_counters,
            max_retained_frames: max_retained,
        }
    }

    #[test]
    fn shared_e2e_window_accepts_low_rate_path_skew() {
        let skew = replay_skew(10_000);
        assert_eq!(
            skew.hop_accepted, skew.produced,
            "per-Label Hop windows never reject ordered arrivals"
        );
        assert_eq!(skew.unique_counters, skew.produced);
        assert_eq!(
            skew.late_drops, 0,
            "80ms path skew stays inside the E2E window"
        );
        assert_eq!(skew.e2e_accepted, skew.produced);
        assert!(skew.max_retained_frames <= 16_000);
    }

    #[test]
    fn shared_e2e_window_drops_late_slow_path_frames_at_high_rate() {
        // Per-Label Hop windows stay in order; only the shared E2E window is exceeded.
        let skew = replay_skew(100_000);
        assert_eq!(
            skew.hop_accepted, skew.produced,
            "per-Label Hop windows never reject ordered arrivals"
        );
        assert!(skew.late_drops > 0);
        assert_eq!(skew.e2e_accepted + skew.late_drops, skew.produced);
        assert_eq!(skew.unique_counters, skew.produced);
        assert!(skew.max_retained_frames <= 16_000);
    }
}
