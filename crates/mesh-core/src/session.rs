//! Noise authentication and per-Epoch end-to-end DATA state.
use crate::identity::{Identity, NOISE, Trust};
use crate::{EpochId, Error, NetworkId, NodeId, Result};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use mesh_wire::{DataHeader, HEADER_LEN};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

pub const REKEY_PACKETS: u64 = 1 << 32;
pub const REKEY_SECS: u64 = 3600;
pub const WINDOW: u64 = 4096;

pub fn prologue(network: NetworkId, initiator: NodeId, responder: NodeId) -> Vec<u8> {
    let mut out = b"mesh-noise-xx-v1\0".to_vec();
    out.extend([1, 1, 1]); // handshake, DATA and CONTROL versions; only one suite in v1.
    out.extend(network);
    out.extend(initiator);
    out.extend(responder);
    out
}
pub fn epoch_context(hash: &[u8]) -> EpochId {
    let mut h = blake3::Hasher::new();
    h.update(b"mesh-epoch-ctx-v1\0");
    h.update(hash);
    h.finalize().as_bytes()[..16]
        .try_into()
        .expect("fixed size")
}
fn aad(network: NetworkId, i: NodeId, r: NodeId, direction: u8, epoch: EpochId) -> Vec<u8> {
    let mut out = b"mesh-data-v1\0".to_vec();
    out.push(0x11);
    out.extend(network);
    out.extend(i);
    out.extend(r);
    out.push(direction);
    out.extend(epoch);
    out
}
fn nonce(counter: u64) -> Nonce {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n.into()
}

pub struct Handshake {
    noise: snow::HandshakeState,
    certificate: Vec<u8>,
    network: NetworkId,
    initiator: NodeId,
    responder: NodeId,
    peer_verified: bool,
}
impl Handshake {
    pub fn new(
        local: &Identity,
        trust: &Trust,
        peer: NodeId,
        is_initiator: bool,
        now: u64,
    ) -> Result<Self> {
        if local.id() == peer || !trust.member(&peer)?.data || !trust.member(&local.id())?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        let (i, r) = if is_initiator {
            (local.id(), peer)
        } else {
            (peer, local.id())
        };
        let context = prologue(trust.network, i, r);
        let builder = snow::Builder::new(NOISE.parse()?)
            .local_private_key(local.private())?
            .prologue(&context)?;
        let noise = if is_initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        Ok(Self {
            noise,
            certificate: local.certificate(
                trust.network,
                now.saturating_sub(1),
                now.saturating_add(7200),
            ),
            network: trust.network,
            initiator: i,
            responder: r,
            peer_verified: false,
        })
    }
    pub fn write(&mut self) -> Result<Vec<u8>> {
        let first = self.noise.is_initiator() && self.noise.get_remote_static().is_none();
        let payload = if first { &[][..] } else { &self.certificate };
        let mut out = vec![0; 512];
        let n = self.noise.write_message(payload, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
    pub fn read(&mut self, message: &[u8], trust: &Trust, now: u64) -> Result<()> {
        if message.len() > 512 || trust.network != self.network {
            return Err(Error::Invalid("BAD_SIGNAL"));
        }
        let mut payload = [0; 256];
        let n = self.noise.read_message(message, &mut payload)?;
        if let Some(remote) = self.noise.get_remote_static() {
            let expected = if self.noise.is_initiator() {
                self.responder
            } else {
                self.initiator
            };
            trust.verify_certificate(&payload[..n], expected, remote, now)?;
            self.peer_verified = true;
        } else if n != 0 {
            return Err(Error::Invalid("MSG1_PAYLOAD_FORBIDDEN"));
        }
        Ok(())
    }
    pub fn finish(mut self, now_monotonic: u64) -> Result<Session> {
        if !self.noise.is_handshake_finished() || !self.peer_verified {
            return Err(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"));
        }
        let epoch = epoch_context(self.noise.get_handshake_hash());
        // Standard Noise Split is required because snow transport doesn't expose custom AAD.
        let (i_key, r_key) = self.noise.dangerously_get_raw_split();
        let i_key = Zeroizing::new(i_key);
        let r_key = Zeroizing::new(r_key);
        let direction = u8::from(!self.noise.is_initiator());
        let (send, recv) = if direction == 0 {
            (i_key, r_key)
        } else {
            (r_key, i_key)
        };
        Ok(Session {
            epoch,
            send,
            recv,
            send_aad: aad(
                self.network,
                self.initiator,
                self.responder,
                direction,
                epoch,
            ),
            recv_aad: aad(
                self.network,
                self.initiator,
                self.responder,
                1 - direction,
                epoch,
            ),
            counter: AtomicU64::new(0),
            replay: Replay::default(),
            born: now_monotonic,
        })
    }
}

pub struct Session {
    pub epoch: EpochId,
    send: Zeroizing<[u8; 32]>,
    recv: Zeroizing<[u8; 32]>,
    send_aad: Vec<u8>,
    recv_aad: Vec<u8>,
    counter: AtomicU64,
    replay: Replay,
    born: u64,
}
impl Session {
    /// All paths borrow the same Session; there are no per-Path nonce counters.
    pub fn encrypt(&self, packet: &[u8], label: u16, ttl: u8, now: u64) -> Result<Vec<u8>> {
        validate_ip(packet)?;
        if now.saturating_sub(self.born) >= REKEY_SECS {
            return Err(Error::Invalid("REKEY_REQUIRED"));
        }
        let counter = self
            .counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REKEY_PACKETS).then(|| n + 1)
            })
            .map_err(|_| Error::Invalid("REKEY_REQUIRED"))?;
        let header = DataHeader {
            ttl,
            label,
            counter,
        }
        .encode_prefix()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&self.send[..])
            .map_err(|_| Error::Invalid("KEY_SIZE"))?;
        let body = cipher
            .encrypt(
                &nonce(counter),
                Payload {
                    msg: packet,
                    aad: &self.send_aad,
                },
            )
            .map_err(|_| Error::Invalid("AEAD_ENCRYPT"))?;
        if body.len() + HEADER_LEN > 65535 {
            return Err(Error::Invalid("MTU_TOO_SMALL"));
        }
        let mut out = header.to_vec();
        out.extend(body);
        Ok(out)
    }
    /// &mut serializes replay check + authenticate + commit across every receiving Path.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        let header = DataHeader::decode(frame)?;
        if !self.replay.allows(header.counter) {
            return Err(Error::Invalid("REPLAY_OR_TOO_OLD"));
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&self.recv[..])
            .map_err(|_| Error::Invalid("KEY_SIZE"))?;
        let packet = cipher
            .decrypt(
                &nonce(header.counter),
                Payload {
                    msg: &frame[HEADER_LEN..],
                    aad: &self.recv_aad,
                },
            )
            .map_err(|_| Error::Invalid("AEAD_INVALID"))?;
        self.replay.commit(header.counter);
        validate_ip(&packet)?;
        Ok(packet)
    }
}

struct Replay {
    highest: Option<u64>,
    bits: [u64; 64],
}
impl Default for Replay {
    fn default() -> Self {
        Self {
            highest: None,
            bits: [0; 64],
        }
    }
}
impl Replay {
    fn allows(&self, n: u64) -> bool {
        if let Some(high) = self.highest
            && n <= high
        {
            let delta = high - n;
            if delta >= WINDOW {
                return false;
            }
            return self.bits[(n % WINDOW / 64) as usize] & (1 << (n % 64)) == 0;
        }
        true
    }
    fn commit(&mut self, n: u64) {
        if let Some(high) = self.highest
            && n > high
        {
            if n - high >= WINDOW {
                self.bits.fill(0);
            } else {
                for value in high + 1..=n {
                    self.bits[(value % WINDOW / 64) as usize] &= !(1 << (value % 64));
                }
            }
        }
        self.highest = Some(self.highest.map_or(n, |h| h.max(n)));
        self.bits[(n % WINDOW / 64) as usize] |= 1 << (n % 64);
    }
}

/// E4 carries complete, small IPv4/IPv6 packets, not arbitrary or empty bytes.
pub fn validate_ip(packet: &[u8]) -> Result<()> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = (packet[0] & 15) as usize * 4;
            if ihl >= 20
                && ihl <= packet.len()
                && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len()
            {
                return Ok(());
            }
        }
        Some(6)
            if packet.len() >= 40
                && 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize == packet.len() =>
        {
            return Ok(());
        }
        _ => {}
    }
    Err(Error::Invalid("BAD_INNER_IP"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub fn pair() -> (Session, Session) {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 32]);
        trust.add(a.public(), true, true);
        trust.add(b.public(), true, true);
        let mut i = Handshake::new(&a, &trust, b.id(), true, 1000).unwrap();
        let mut r = Handshake::new(&b, &trust, a.id(), false, 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        i.read(&r.write().unwrap(), &trust, 1000).unwrap();
        r.read(&i.write().unwrap(), &trust, 1000).unwrap();
        (i.finish(0).unwrap(), r.finish(0).unwrap())
    }
    pub fn ip() -> Vec<u8> {
        let mut p = vec![0; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p
    }
    #[test]
    fn shared_counter_aead_and_replay() {
        let (a, mut b) = pair();
        assert_eq!(a.epoch, b.epoch);
        assert_ne!(a.send[..], a.recv[..]);
        let p = ip();
        let first = a.encrypt(&p, 100, 8, 0).unwrap();
        let second = a.encrypt(&p, 200, 8, 0).unwrap();
        assert_eq!(DataHeader::decode(&first).unwrap().counter, 0);
        assert_eq!(DataHeader::decode(&second).unwrap().counter, 1);
        let mut relayed = first.clone();
        relayed[1] = 7;
        relayed[3] = 42;
        for byte in [4, 11, 12, first.len() - 1] {
            let mut bad = first.clone();
            bad[byte] ^= 0x80;
            assert!(b.decrypt(&bad).is_err());
        }
        assert_eq!(b.decrypt(&second).unwrap(), p);
        assert_eq!(b.decrypt(&relayed).unwrap(), p);
        assert!(b.decrypt(&first).is_err());
        let mut a = a;
        assert_eq!(a.decrypt(&b.encrypt(&p, 1, 1, 0).unwrap()).unwrap(), p);
        a.counter.store(REKEY_PACKETS, Ordering::Relaxed);
        assert!(a.encrypt(&p, 1, 1, 0).is_err());
        assert!(b.encrypt(&p, 1, 1, 3600).is_err());
    }
    #[test]
    fn concurrent_paths_share_counter() {
        let (a, _) = pair();
        let packets = std::thread::scope(|scope| {
            let handles: Vec<_> = (1..=32)
                .map(|label| {
                    let session = &a;
                    scope.spawn(move || session.encrypt(&ip(), label, 8, 0).unwrap())
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let counters: std::collections::BTreeSet<_> = packets
            .iter()
            .map(|p| DataHeader::decode(p).unwrap().counter)
            .collect();
        assert_eq!(counters, (0..32).collect());
    }
    #[test]
    fn replay_boundary_and_new_epoch() {
        let mut w = Replay::default();
        w.commit(0);
        w.commit(4095);
        assert!(!w.allows(0));
        assert!(w.allows(1));
        w.commit(4096);
        assert!(!w.allows(0));
        assert!(w.allows(1));
        w.commit(1);
        assert!(!w.allows(1));
        w.commit(u64::MAX);
        assert!(!w.allows(4096));
        assert!(w.allows(u64::MAX - 1));
        let (a, mut b) = pair();
        let (new_a, mut new_b) = pair();
        assert_ne!(a.epoch, new_a.epoch);
        let old = a.encrypt(&ip(), 1, 1, 0).unwrap();
        assert!(new_b.decrypt(&old).is_err());
        assert!(b.decrypt(&old).is_ok());
    }
    #[test]
    fn fixed_crypto_vector() {
        fn bytes(s: &str) -> [u8; 32] {
            let mut out = [0; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
            }
            out
        }
        fn hex(s: &[u8]) -> String {
            s.iter().map(|b| format!("{b:02x}")).collect()
        }
        // RFC 7748 static keys; deterministic ephemeral keys are test-only.
        let a = Identity::fixture(
            [11; 32],
            bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        );
        let b = Identity::fixture(
            [22; 32],
            bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
            bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
        );
        let mut t = Trust::new([1; 32]);
        t.add(a.public(), true, true);
        t.add(b.public(), true, true);
        let context = prologue(t.network, a.id(), b.id());
        let mut i = Handshake::new(&a, &t, b.id(), true, 1000).unwrap();
        i.noise = snow::Builder::new(NOISE.parse().unwrap())
            .local_private_key(a.private())
            .unwrap()
            .prologue(&context)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&[3; 32])
            .build_initiator()
            .unwrap();
        let mut r = Handshake::new(&b, &t, a.id(), false, 1000).unwrap();
        r.noise = snow::Builder::new(NOISE.parse().unwrap())
            .local_private_key(b.private())
            .unwrap()
            .prologue(&context)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&[4; 32])
            .build_responder()
            .unwrap();
        let one = i.write().unwrap();
        r.read(&one, &t, 1000).unwrap();
        i.read(&r.write().unwrap(), &t, 1000).unwrap();
        r.read(&i.write().unwrap(), &t, 1000).unwrap();
        assert_eq!(i.noise.get_handshake_hash(), r.noise.get_handshake_hash());
        assert_eq!(
            hex(i.noise.get_handshake_hash()),
            "0dd467eecd283f8f96f479fc21ac495159dbb5f77dfbc992fa7b23d61c145875"
        );
        let i = i.finish(0).unwrap();
        let mut r = r.finish(0).unwrap();
        assert_eq!(hex(&i.epoch), "23284c65155ecd62ba4cd86522626433");
        assert_eq!(
            hex(&one),
            "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"
        );
        assert_eq!(
            hex(&i.send_aad),
            "6d6573682d646174612d76310011010101010101010101010101010101010101010101010101010101010101010199cc009d1c776e7d6a3bd27e9592cd8bd965d40c75ab9575d6dc76d5fe5e3bbef31e5c830b7b9d03186881febf40acbca2d4b48468046ec937defc4730cea74b0023284c65155ecd62ba4cd86522626433"
        );
        let encrypted = i.encrypt(&ip(), 100, 8, 0).unwrap();
        assert_eq!(
            hex(&encrypted),
            "110800640000000000000000efe23f9d89c8dbfcb2cdcbdaa028dada085c296df86f7778d38bd372ca3e2cd83054abcf9141510f"
        );
        assert_ne!(&i.epoch[..], &i.send[..16]);
        assert_eq!(r.decrypt(&encrypted).unwrap(), ip());
    }
    #[test]
    fn malformed_ip() {
        assert!(validate_ip(&[]).is_err());
        let mut p = ip();
        p[2] = 1;
        assert!(validate_ip(&p).is_err());
        let mut p = vec![0; 40];
        p[0] = 0x60;
        assert!(validate_ip(&p).is_ok());
        p[5] = 1;
        assert!(validate_ip(&p).is_err());
    }
    #[test]
    fn wrong_role_or_network_fails() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut trust = Trust::new([1; 32]);
        trust.add(a.public(), false, true);
        trust.add(b.public(), false, true);
        let mut i = Handshake::new(&a, &trust, b.id(), true, 1000).unwrap();
        let mut other = trust.clone();
        other.network = [2; 32];
        let mut r = Handshake::new(&b, &other, a.id(), false, 1000).unwrap();
        r.read(&i.write().unwrap(), &other, 1000).unwrap();
        assert!(i.read(&r.write().unwrap(), &trust, 1000).is_err());
        let mut i = Handshake::new(&a, &trust, b.id(), true, 1000).unwrap();
        let mut wrong_role = Handshake::new(&b, &trust, a.id(), true, 1000).unwrap();
        assert!(wrong_role.read(&i.write().unwrap(), &trust, 1000).is_err());
    }
}
