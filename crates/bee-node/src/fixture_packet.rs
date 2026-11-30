//! Synthetic IP packets shared by loopback experiments and the isolated kernel fixture.

pub fn ipv4(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 20 + payload.len()];
    out[0] = 0x45;
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out[8] = 64;
    out[9] = 253;
    out[12..16].copy_from_slice(&[10, 0, 0, 1]);
    out[16..20].copy_from_slice(&[10, 0, 0, 2]);
    out[20..].copy_from_slice(payload);
    let mut sum: u32 = out[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    out[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    out
}

pub fn ipv6(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 40 + payload.len()];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[6] = 253;
    out[7] = 64;
    out[8] = 0xfd;
    out[23] = 1;
    out[24] = 0xfd;
    out[39] = 2;
    out[40..].copy_from_slice(payload);
    out
}
