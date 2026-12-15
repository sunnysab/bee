// SPDX-License-Identifier: GPL-2.0-or-later
pub const HOP_WINDOW_BITS: usize = 2048;

pub fn allows(highest: u64, words: &[u64], counter: u64) -> bool {
    if !(1..=1024).contains(&words.len()) {
        return false;
    }
    let width = words.len() as u64 * 64;
    counter > highest
        || (highest - counter < width
            && words[(counter / 64 % words.len() as u64) as usize] & (1 << (counter % 64)) == 0)
}

pub fn commit(highest: &mut u64, words: &mut [u64], counter: u64) -> bool {
    if !allows(*highest, words, counter) {
        return false;
    }
    let count = words.len() as u64;
    if counter > *highest {
        if counter - *highest >= count * 64 {
            words.fill(0);
        } else {
            let mut start = *highest + 1;
            loop {
                let end = (start | 63).min(counter);
                let mask = (u64::MAX << (start % 64)) & (u64::MAX >> (63 - end % 64));
                words[(start / 64 % count) as usize] &= !mask;
                if end == counter {
                    break;
                }
                start = end + 1;
            }
        }
        *highest = counter;
    }
    words[(counter / 64 % count) as usize] |= 1 << (counter % 64);
    true
}
