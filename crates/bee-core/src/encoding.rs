//! Stable textual encodings shared by configuration, control and CLI.

/// Render bytes as lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    base16ct::lower::encode_string(bytes)
}

/// Append lowercase hexadecimal without allocating an intermediate string.
pub fn push_hex(out: &mut String, bytes: &[u8]) {
    let mut buffer = [0; 128];
    for chunk in bytes.chunks(64) {
        out.push_str(
            base16ct::lower::encode_str(chunk, &mut buffer).expect("sufficient output buffer"),
        );
    }
}

/// Decode exactly `N` bytes of lowercase hexadecimal.
pub fn decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    base16ct::lower::decode(value, &mut result).ok()?;
    Some(result)
}

/// Decode exactly `N` bytes of hexadecimal, accepting either letter case.
pub fn decode_mixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    base16ct::mixed::decode(value, &mut result).ok()?;
    Some(result)
}

/// 逐对解析允许正号的标识符。严格的协议字段应使用 `decode`。
pub fn decode_mixed_radix<const N: usize>(value: &str) -> Option<[u8; N]> {
    if let Some(result) = decode_mixed(value) {
        return Some(result);
    }
    if value.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    for (out, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let pair = [if pair[0] == b'+' { b'0' } else { pair[0] }, pair[1]];
        base16ct::mixed::decode(pair, std::slice::from_mut(out)).ok()?;
    }
    Some(result)
}

/// Decode an even-length lowercase hexadecimal byte string.
pub fn decode_vec(value: &[u8]) -> Option<Vec<u8>> {
    base16ct::lower::decode_vec(value).ok()
}

/// Decode an even-length hexadecimal byte string in either letter case.
pub fn decode_mixed_vec(value: &[u8]) -> Option<Vec<u8>> {
    base16ct::mixed::decode_vec(value).ok()
}
