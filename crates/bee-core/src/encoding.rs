//! Stable textual encodings shared by configuration, control and CLI.

use std::fmt::Write as _;

/// Render bytes as lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

/// Decode exactly `N` bytes of lowercase hexadecimal.
pub fn decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let high = digit(pair[0])?;
        let low = digit(pair[1])?;
        *byte = (high << 4) | low;
    }
    Some(result)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}
