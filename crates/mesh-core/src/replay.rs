//! Shared bounded replay bitmap. Callers must authenticate before committing.
//! A mutable borrow serializes each check/authenticate/commit transaction.
pub(crate) struct Replay {
    highest: Option<u64>,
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
            return Err(crate::Error::Invalid("BAD_REPLAY_WINDOW"));
        }
        Ok(Self {
            highest: None,
            bits: vec![0; bits / 64],
        })
    }

    fn width(&self) -> u64 {
        self.bits.len() as u64 * 64
    }

    pub(crate) fn allows(&self, n: u64) -> bool {
        if let Some(high) = self.highest
            && n <= high
        {
            let delta = high - n;
            if delta >= self.width() {
                return false;
            }
            return self.bits[(n % self.width() / 64) as usize] & (1 << (n % 64)) == 0;
        }
        true
    }
    pub(crate) fn commit(&mut self, n: u64) {
        let width = self.width();
        if let Some(high) = self.highest
            && n > high
        {
            if n - high >= width {
                self.bits.fill(0);
            } else {
                for value in high + 1..=n {
                    self.bits[(value % width / 64) as usize] &= !(1 << (value % 64));
                }
            }
        }
        self.highest = Some(self.highest.map_or(n, |h| h.max(n)));
        self.bits[(n % width / 64) as usize] |= 1 << (n % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_is_locally_bounded_and_accepts_gaps_and_reordering() {
        for bits in [0, 1, 63, 65, 65537, usize::MAX] {
            assert!(matches!(
                Replay::new(bits),
                Err(crate::Error::Invalid("BAD_REPLAY_WINDOW"))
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
}
