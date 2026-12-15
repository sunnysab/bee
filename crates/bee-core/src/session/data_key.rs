//! 每个方向共享一个不可变的 DATA 密钥。计数预留和重放提交仍由 Session 负责。
use crate::{Error, Result};
use zeroize::Zeroizing;

pub(super) struct DataKey {
    // Linux 数据面交接需要原始 Noise Split 密钥。
    pub(super) raw: Zeroizing<[u8; 32]>,
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    cipher: aws_lc_rs::aead::LessSafeKey,
}

pub(super) fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
impl DataKey {
    pub(super) fn new(raw: Zeroizing<[u8; 32]>) -> Result<Self> {
        use aws_lc_rs::aead::{CHACHA20_POLY1305, LessSafeKey, UnboundKey};
        let key = UnboundKey::new(&CHACHA20_POLY1305, &raw[..])
            .map_err(|_| Error::Invalid("AEAD_KEY_INIT"))?;
        Ok(Self {
            raw,
            cipher: LessSafeKey::new(key),
        })
    }

    pub(super) fn seal(&self, counter: u64, aad: &[u8], payload: &mut [u8]) -> Result<[u8; 16]> {
        use aws_lc_rs::aead::{Aad, Nonce};
        let tag = self
            .cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce(counter)),
                Aad::from(aad),
                payload,
            )
            .map_err(|_| Error::Invalid("AEAD_ENCRYPT"))?;
        Ok(tag.as_ref().try_into().expect("ChaCha20-Poly1305 tag"))
    }

    pub(super) fn open(&self, counter: u64, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::aead::{Aad, Nonce};
        let mut packet = data.to_vec();
        let len = self
            .cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce(counter)),
                Aad::from(aad),
                &mut packet,
            )
            .map_err(|_| Error::Invalid("AEAD_INVALID"))?
            .len();
        packet.truncate(len);
        Ok(packet)
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
impl DataKey {
    pub(super) fn new(raw: Zeroizing<[u8; 32]>) -> Result<Self> {
        Ok(Self { raw })
    }

    pub(super) fn seal(&self, counter: u64, aad: &[u8], payload: &mut [u8]) -> Result<[u8; 16]> {
        use chacha20poly1305::{
            ChaCha20Poly1305,
            aead::{AeadInOut, KeyInit},
        };
        ChaCha20Poly1305::new((&*self.raw).into())
            .encrypt_inout_detached(&nonce(counter).into(), aad, payload.into())
            .map(Into::into)
            .map_err(|_| Error::Invalid("AEAD_ENCRYPT"))
    }

    pub(super) fn open(&self, counter: u64, aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::{
            ChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };
        ChaCha20Poly1305::new((&*self.raw).into())
            .decrypt(&nonce(counter).into(), Payload { msg: data, aad })
            .map_err(|_| Error::Invalid("AEAD_INVALID"))
    }
}
